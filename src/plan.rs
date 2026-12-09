//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Discovered modules → one attach plan. The eBPF side has a single fixed-size
//! slot array, so every module a capture found shares one slot space: one slot per
//! unique {object, file_offset} across all of them. A target two modules both hand
//! out is attached once (attaching twice would double-count every call through it),
//! and because its counts then belong to neither module its semantics degrade to
//! COUNT_ONLY (spec §4.7). A module is never silently truncated: a partially
//! attached module would under-report a provider. Scan tables admit in
//! publication-evidence order: unresolved heuristic tables admit until the
//! per-object cap, and their spill is reported as `uncorroborated_candidates`
//! rather than refused. The demand that must fit atomically — the manifest
//! subset, the strongest table, the union of the corroborated/published
//! tables (which bypass the per-object cap), and under broad or Inventory
//! admission the complete validated union — refuses the module whole when it
//! exceeds the remaining budget. That holds for a module new to the capture
//! and for one whose sources no longer list any endpoint the capture attached
//! for it (its old endpoints retire; capture history still names it), except
//! that a shared-scope Detailed ordinary provider refused whole retries as
//! its leading-tables prefix with a named partial gap (JK-22a) — whole
//! refusal stays only when not even the strongest table fits within its
//! reserve-aware budget, or when its corroborated (published) tables
//! together do not fit. A
//! module whose sources still list such endpoints is never refused whole
//! (G-03): when what it needs next does not fit, it keeps those endpoints, no
//! prefix of the rest is attached, and the omission is reported, so it is
//! partial but never silent.
//!
//! Both discovery sources — the memory scan and a manifest — lower into `Discovered`
//! and go through the same `merge`, so there is exactly one implementation of the
//! merge rules rather than two that can drift.

use crate::discovery::identity::{
    GraphRefusal, GraphStep, PinnedObjectId, PinnedObjects, ReconciledModule, forwardable_getter,
};
pub use crate::discovery::scan::Skipped;
use crate::discovery::scan::{
    ObjectExports, ScannedEntry, ScannedInterface, ScannedTable, TableEvidenceScore,
    export_agreement, order_tables_by_evidence, published_walk, standard_ordinal,
    table_evidence_score, table_linkage, table_name_authorized, table_observation_authorized,
};
use crate::inventory_semantics::SemanticRefusal;
use crate::kinds::AliasAgreement;
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use p11scope_ebpf_common::SlotSemantics;
use p11scope_manifest::manifest::{
    Acquisition, InterfaceClassification, Manifest, ObjectRecord, Resolution, SurfaceSource,
    WalkOutcome,
};
use p11scope_manifest::maps::{Device, ObjectKey};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(test)]
#[path = "plan_selection_recovery_tests.rs"]
mod selection_recovery_tests;

/// Immutable admission contract carried by one planner for its whole capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionPolicy {
    /// Existing metrics/profile/trace behavior: the compiled ceiling (2,112
    /// lifetime slots on the wide release profile) or a host-sized smaller
    /// ceiling, with K4 unresolved heuristic tables per physical provider
    /// object. The loader sizes STATS to the same ceiling.
    Detailed(crate::capacity::DetailedBudget),
    /// Compact entry-use inventory: every validated physical target is
    /// count-only and the complete union is admitted atomically within this
    /// endpoint/payload budget.
    Inventory(crate::capacity::InventoryBudget),
    /// Planner preparation for metrics counters: the complete validated union
    /// is count-only within a lifetime endpoint envelope. This policy grants
    /// no native map capacity or runtime activation.
    Counters(crate::capacity::CounterBudget),
}

impl AdmissionPolicy {
    pub const fn detailed() -> Self {
        Self::Detailed(crate::capacity::DetailedBudget::compiled())
    }

    pub fn detailed_sized(slots: u32) -> Self {
        Self::Detailed(crate::capacity::DetailedBudget::sized(slots))
    }

    pub const fn inventory(budget: crate::capacity::InventoryBudget) -> Self {
        Self::Inventory(budget)
    }

    pub const fn counters(budget: crate::capacity::CounterBudget) -> Self {
        Self::Counters(budget)
    }

    fn endpoint_limit(self) -> usize {
        match self {
            Self::Detailed(budget) => budget.slots() as usize,
            Self::Inventory(budget) => budget.endpoint_limit() as usize,
            Self::Counters(budget) => budget.endpoint_limit() as usize,
        }
    }

    fn admits_complete_validated_union(self) -> bool {
        matches!(self, Self::Inventory(_) | Self::Counters(_))
    }

    fn forces_count_only(self) -> bool {
        matches!(self, Self::Inventory(_) | Self::Counters(_))
    }

    fn count_only_subject(self) -> &'static str {
        match self {
            Self::Detailed(_) => "detailed",
            Self::Inventory(_) => "inventory",
            Self::Counters(_) => "counter",
        }
    }

    fn capacity_subject(self) -> &'static str {
        match self {
            Self::Detailed(_) | Self::Inventory(_) => "attach slots",
            Self::Counters(_) => "counter endpoints",
        }
    }

    fn validate_count(self, endpoints: usize) -> Result<(), String> {
        match self {
            Self::Detailed(budget) if endpoints <= budget.slots() as usize => Ok(()),
            Self::Detailed(budget) => Err(format!(
                "attach plan requires {endpoints} allocated slots but only {} are available",
                budget.slots()
            )),
            Self::Inventory(budget) => budget.validate_count(endpoints),
            Self::Counters(budget) => budget.validate_count(endpoints),
        }
    }

    fn checked_required(self, current: usize, additions: usize) -> Result<usize, String> {
        let required = current.checked_add(additions).ok_or_else(|| {
            match self {
                Self::Counters(_) => "counter endpoint requirement overflowed",
                Self::Detailed(_) | Self::Inventory(_) => "attach slot requirement overflowed",
            }
            .to_string()
        })?;
        self.validate_count(required)?;
        Ok(required)
    }
}

/// Capture-local module index; the stable identity in output is {dev, ino, sha256, path}.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AggregateOwner {
    Unowned,
    Sole(ModuleId),
    Ambiguous,
}

impl AggregateOwner {
    fn from_module_ids(module_ids: &[ModuleId]) -> Self {
        match module_ids {
            [] => Self::Unowned,
            [module] => Self::Sole(*module),
            _ => Self::Ambiguous,
        }
    }

    fn merge(self, current: Self) -> Self {
        match (self, current) {
            (Self::Ambiguous, _) | (_, Self::Ambiguous) => Self::Ambiguous,
            (Self::Unowned, _) | (_, Self::Unowned) => Self::Unowned,
            (Self::Sole(previous), Self::Sole(current)) if previous == current => self,
            (Self::Sole(_), Self::Sole(_)) => Self::Ambiguous,
        }
    }

    /// Reclaim application: a cell cleared to `Unowned` (a candidate that was
    /// never accepted) takes the returning target's sole owner, so its counts
    /// are attributable again. Ambiguous cells stay ambiguous; two sole
    /// owners still merge to ambiguous.
    fn reclaim(self, current: Self) -> Self {
        match self {
            Self::Unowned => current,
            _ => self.merge(current),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub index: u32,
    /// Fixed descriptor selected by the static attach cookie. Zero is
    /// count-only; canonical descriptors are `function_id + 1`.
    pub descriptor_index: u32,
    /// The object the probe attaches into — a table entry may legally point
    /// into a dependency rather than the module that published it.
    pub object: PinnedObjectId,
    /// That object's pathname as discovery saw it, for messages only.
    pub object_path: String,
    pub file_offset: u64,
    /// Every distinct function name resolving here, sorted.
    pub names: Vec<String>,
    /// True when >= 2 distinct names share this target: counts belong to
    /// the group, never to one name.
    pub aliased: bool,
    pub semantics: SlotSemantics,
    /// True only when every surviving canonical-name claim at this exact
    /// pinned target is operator-attested. Scan-only claims stay count-only.
    pub semantic_authorized: bool,
    /// At least one name was unknown, the aliased names disagreed, or two
    /// modules claim this target.
    pub semantic_ambiguous: bool,
    /// True only when every surface exposing this exact target is a
    /// standard interface carrying CKF_INTERFACE_FORK_SAFE.
    pub fork_safe: bool,
    /// Every module claiming this exact {object, offset}. Length >= 2 ⇒ ambiguous.
    pub module_ids: Vec<ModuleId>,
}

/// Per-slot object authority computed from the sealed plan: either the
/// frozen cookie stays eligible, or the claim is refused with its reason
/// and fresh alias verdict. Inactive in slice A.
#[cfg_attr(not(test), allow(dead_code))] // Slices B/C admit markers from this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObjectSlotEligibility {
    Eligible {
        descriptor_index: u32,
    },
    Refused {
        reason: SemanticRefusal,
        agreement: AliasAgreement,
    },
}

/// The presented name for a slot no authorized source named: an unlinked
/// heuristic table's ordinal labels are positional guesses, never attributions.
/// Transparent in a slot's claim set — an authorized name always wins over it —
/// never a rival claim and never semantic authority.
pub(crate) const UNKNOWN_FUNCTION_NAME: &str = "unknown";

/// Why one target's decoded label cannot be presented as a PKCS#11 name.
/// Unknown stays unknown only with a named reason: slots whose final
/// names are `[UNKNOWN_FUNCTION_NAME]` carry the union of their
/// contributors' reasons in `functions[].unnamed_reasons`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum UnprovenNames {
    /// A scan-decoded heuristic table: no interface linkage, live
    /// return, manifest, or export proof published it as the
    /// provider's table (the only way a scan target is unauthorized).
    HeuristicTable,
    /// A manifest selection table no exact-standard v3 query proved:
    /// counted, but its positions are not standard names.
    SelectionWithoutStandardProof,
}

impl UnprovenNames {
    /// The stable schema token rendered in `functions[].unnamed_reasons`.
    pub(crate) const fn token(self) -> &'static str {
        match self {
            Self::HeuristicTable => "heuristic_table",
            Self::SelectionWithoutStandardProof => "selection_without_standard_proof",
        }
    }
}

/// One table ordinal that reaches a slot's exact target (review answer (c)).
/// Several on one target are several ordinals sharing it — the grouping an
/// unnamed row would otherwise hide. The ordinal is a position, never a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct SlotOrdinal {
    /// The reaching table's version-word file offset, the same value
    /// `discovery[].tables[].file_offset` publishes; `None` for a manifest
    /// surface or selection table (no table location) and for a table with
    /// no provable file owner.
    pub table_file_offset: Option<u64>,
    /// Position in the standard function list (the pinned 104-name catalog,
    /// of which every walkable layout is a prefix).
    pub ordinal: u16,
}

/// The pinned object a slot attaches into, identified exactly as
/// `discovery[].objects[]` identifies it. File facts only.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TargetObject {
    pub dev: (u64, u64),
    pub ino: u64,
    pub sha256: Option<String>,
}

/// The one display label for a slot: its names, or — for a slot no
/// authorized source named — `function #<ordinal> (unnamed)` per
/// distinct ordinal reaching it (`function@0x<offset> (unnamed)` when
/// none does), so unnamed rows stay distinguishable without
/// presenting a positional guess as a name.
pub(crate) fn presented_label(
    names: &[String],
    ordinals: &[SlotOrdinal],
    file_offset: u64,
) -> String {
    if names != [UNKNOWN_FUNCTION_NAME] {
        return names.join("|");
    }
    let mut numbers: Vec<u16> = ordinals.iter().map(|ordinal| ordinal.ordinal).collect();
    numbers.sort_unstable();
    numbers.dedup();
    if numbers.is_empty() {
        return format!("function@0x{file_offset:x} (unnamed)");
    }
    numbers
        .iter()
        .map(|number| format!("function #{number} (unnamed)"))
        .collect::<Vec<_>>()
        .join("|")
}

/// `unknown` is the absence of a name claim: it never survives beside a real
/// name. Applied everywhere slot names union (merge drops it from the claim
/// map before collecting; extend and selection drop it from the vec).
fn drop_transparent_unknown(names: &mut Vec<String>) {
    if names.len() > 1 {
        names.retain(|name| name != UNKNOWN_FUNCTION_NAME);
    }
}

/// Opens every `modules_skipped` reason for a module that was already
/// attached when its growth did not fit (G-03): it keeps the endpoints it
/// had, so it is partially covered, never refused. A whole refusal opens
/// with `module needs` instead.
const GROWTH_OMISSION: &str = "admitted module needs";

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
const CLOSURE_ARRAY_MARKER: &str = "(a proxy closure array is admitted whole";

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
fn closure_array_note(policy: AdmissionPolicy, broad_admit: bool) -> &'static str {
    if matches!(policy, AdmissionPolicy::Detailed(_)) && !broad_admit {
        CLOSURE_ARRAY_NOTE_DETAILED
    } else {
        CLOSURE_ARRAY_NOTE_WHOLE
    }
}

/// What an unpublished closure-array gap says instead of a demand: nothing
/// it holds may attach yet, whatever the free capacity.
const CLOSURE_UNPUBLISHED: &str = "is published yet";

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
const CAPACITY_LOWERING_HEAD: &str = "attached count-only for capacity";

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
fn partial_tier(canonical: &str) -> u8 {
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
fn partial_family(canonical: &str) -> Option<u8> {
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
fn partial_tier1_singleton(canonical: &str) -> bool {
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
fn partial_tier0(canonical: &str) -> bool {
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
fn canonical_partial_name<'a>(target: &Target<'a>) -> &'a str {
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
struct GrowthOmission<'a> {
    omitted: usize,
    capacity: usize,
    in_use: usize,
    retired: usize,
    kept: usize,
    policy: AdmissionPolicy,
    holders: &'a [(&'a str, usize)],
    provider_remedies: bool,
    counter_hint: bool,
}

fn growth_omission_reason(details: &GrowthOmission) -> String {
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
fn capacity_lowering_reason(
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

/// A module's admission class, in admission order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AdmissionClass {
    /// Named by the operator's `--manifest`: attested, admitted first and
    /// under the named-scope rule.
    Operator,
    /// At least one table with publication evidence, and no closure-array
    /// excess of unresolved lookalikes. Observation authorization is independent
    /// of the permission to present ordinal names as API names.
    Corroborated,
    /// Only unresolved heuristic tables, at most [`MAX_TABLES_PER_OBJECT`].
    Heuristic,
    /// More than [`MAX_TABLES_PER_OBJECT`] *unresolved* lookalike tables in
    /// one object: a proxy's closure array (p11-kit decodes 64). A call
    /// through the proxy is seen at the real provider's own functions once
    /// that provider is attached, and the whole array (~6,656 endpoints)
    /// never fits, so it is decided last in every scope. A Detailed
    /// closure admits only its published tables when unnamed (Route A);
    /// an operator-named one keeps its reserve-capped leading-templates
    /// prefix (whole first when late-start) before published-only — the
    /// remote-client exception. Inventory/Counters/broad closures admit
    /// whole under their complete-union rule. Refused whole, or left
    /// awaiting publication, when none of those admit.
    ClosureArray,
}

impl AdmissionClass {
    const fn leaves_reserve(self) -> bool {
        matches!(self, Self::Heuristic | Self::ClosureArray)
    }
}

/// One object's admission class and its distinct *unresolved* lookalike
/// count. Corroborated (interface-linked, live-return, manifest or
/// export-authorized) tables never count as lookalikes: a genuine
/// multi-table provider (NSS softokn) is corroborated however many tables
/// it publishes, while a proxy closure array (p11-kit) stays one however
/// few linked tables it keeps beside its templates. The count feeds the
/// shared-scope within-class order and the closure-array refusal message,
/// both of which are about lookalikes.
fn admission_class(group: &[Discovered<'_>]) -> (AdmissionClass, usize) {
    let mut observations = BTreeMap::<TableKey, bool>::new();
    for (piece, module) in group.iter().enumerate() {
        let Some(evidence) = &module.scan_evidence else {
            continue;
        };
        for (index, table) in evidence.tables.iter().enumerate() {
            let authorized = table_observation_authorized(
                table,
                &table_evidence_score(
                    index,
                    evidence.tables,
                    evidence.interfaces,
                    &[],
                    &[],
                    &evidence.exports,
                ),
            );
            observations
                .entry(table_key(piece, index, table))
                .and_modify(|known| *known |= authorized)
                .or_insert(authorized);
        }
    }
    let unresolved = observations
        .values()
        .filter(|authorized| !**authorized)
        .count();
    let corroborated = observations.values().any(|authorized| *authorized);
    let class = if group.iter().any(|module| module.scan_evidence.is_none()) {
        AdmissionClass::Operator
    } else if unresolved > MAX_TABLES_PER_OBJECT {
        AdmissionClass::ClosureArray
    } else if corroborated {
        AdmissionClass::Corroborated
    } else {
        AdmissionClass::Heuristic
    };
    (class, unresolved)
}

impl AdmissionClass {
    /// The catalog label for this class. `operator` never appears in a
    /// scan-only lowering (no manifests), but the mapping stays total so a
    /// future manifest-aware catalog cannot mislabel it.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Corroborated => "corroborated",
            Self::Heuristic => "heuristic",
            Self::ClosureArray => "closure_array",
        }
    }
}

/// Scan-evidence-only classification of one pinned object's reconciled
/// observations: the same [`lower_scanned`] + [`admission_class`] the merge
/// decides by, so the reported class is the deciding class, never a
/// reimplementation. Pure over its inputs — no attach, no history, no
/// budget — which is what makes it safe for `inspect --system` to call on
/// every catalog object. Returns the class label and the unresolved
/// lookalike count (meaningful for `closure_array`).
pub(crate) fn classify_scanned_object(modules: &[ReconciledModule]) -> (&'static str, usize) {
    let lowered: Vec<Discovered<'_>> = modules.iter().map(lower_scanned).collect();
    let (class, lookalikes) = admission_class(&lowered);
    (class.label(), lookalikes)
}

/// One module's view of the slot budget: the policy's capacity, or less for a
/// shared-scope module that must leave the reserve free. A check that adds
/// nothing always fits, so kept endpoints never fail it.
#[derive(Debug, Clone, Copy)]
struct GroupBudget {
    policy: AdmissionPolicy,
    ceiling: usize,
}

impl GroupBudget {
    fn checked_required(self, current: usize, additions: usize) -> Result<usize, String> {
        let required = self.policy.checked_required(current, additions)?;
        if additions > 0 && required > self.ceiling {
            return Err(format!(
                "attach plan requires {required} slots but only {} are open to this module",
                self.ceiling
            ));
        }
        Ok(required)
    }
}

/// One module's admission, decided before any module is built.
enum AdmissionDecision {
    Admitted {
        admitted: BTreeSet<TableKey>,
        refused_growth: Option<BTreeSet<AttachKey>>,
        kept: BTreeSet<AttachKey>,
        /// Allocated slots once this module was admitted.
        allocated_slots: usize,
        /// Part 0: a closure array admitted as a leading-templates prefix
        /// (not whole) names its covered tables for the report.
        closure_prefix: Option<(usize, usize)>,
        /// An already-loaded unnamed closure admitted published-only
        /// names its covered tables when it spills unpublished
        /// templates: templates handed out before the capture started
        /// can still be called, so the spill is a partial gap, never
        /// silent.
        closure_published_partial: Option<(usize, usize)>,
        /// JK-22a: an ordinary provider admitted as a leading-tables
        /// prefix (not whole) names its attached endpoints beside its
        /// needed endpoints for the report.
        provider_prefix: Option<(usize, usize)>,
        /// Function-level partial: the admitted subset, or `None` for a
        /// whole- or prefix-admitted module. The build filters targets
        /// to this set when present.
        partial_keys: Option<BTreeSet<AttachKey>>,
        /// Function-level partial record: attached endpoints beside
        /// needed endpoints for the report.
        provider_partial: Option<(usize, usize)>,
    },
    Refused {
        skipped: Skipped,
        kind: RefusalKind,
    },
}

/// Names at most this many slot holders in a capacity refusal.
const REFUSAL_HOLDERS_SHOWN: usize = 3;

/// `N are in use (A active, R retired[; held by …])`: retired slots stay
/// allocated for the capture lifetime until a cleared exact target reclaims
/// them, so "in use" alone overstated what live modules hold.
fn slot_use(in_use: usize, retired: usize, holders: &[(&str, usize)]) -> String {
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

/// Active endpoints by module path, largest first.
fn slot_holders<'a>(
    holding: &BTreeMap<PinnedObjectId, usize>,
    paths: &BTreeMap<PinnedObjectId, &'a str>,
) -> Vec<(&'a str, usize)> {
    let mut holders: Vec<(&str, usize)> = holding
        .iter()
        .filter(|(_, count)| **count > 0)
        .filter_map(|(object, count)| paths.get(object).map(|path| (*path, *count)))
        .collect();
    holders.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));
    holders
}

/// A whole-module capacity refusal: the demand, the budget, what holds it,
/// and — in a shared scope — the reserve and how to aim the capture.
/// Provider refusals name every remedy valid in this command and scope;
/// closure-array refusals keep their specialized text (the gap line already
/// says where forwarded calls are counted).
struct CapacityRefusal<'a> {
    policy: AdmissionPolicy,
    needed: usize,
    capacity: usize,
    in_use: usize,
    retired: usize,
    holders: Vec<(&'a str, usize)>,
    reserve: Option<usize>,
    closure_tables: Option<usize>,
    aim_hint: bool,
    naming_hint: bool,
    counter_hint: bool,
    /// A Detailed closure array limited to its published tables, with none
    /// published: not refused for capacity, so no demand is stated.
    unpublished: bool,
    /// Task 1.6 broad admission lifts even a Detailed closure back to the
    /// complete-union whole rule, so the note states whole admission.
    broad_admit: bool,
}

impl CapacityRefusal<'_> {
    fn reason(&self) -> String {
        let note = closure_array_note(self.policy, self.broad_admit);
        if self.unpublished {
            let mut reason = format!(
                "a proxy closure array in a detailed capture attaches only its published \
                 tables, and none of its {} lookalike function tables {CLOSURE_UNPUBLISHED}, \
                 so calls through it are not counted {note}; the providers it \
                 forwards to attach when they load",
                self.closure_tables.unwrap_or_default()
            );
            // Unnamed only: an operator-named closure was already named.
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
            self.policy.capacity_subject(),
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

/// How a plan orders module admission against its one capture-lifetime slot
/// budget. Carried by the plan for the whole capture, like [`AdmissionPolicy`],
/// so every live rebuild admits under the rule the capture started with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AdmissionScope {
    /// One named process (`--pid`, `run`), or a capture the operator aimed
    /// with `--module`: providers are admitted first-come in discovery order,
    /// and a Detailed unresolved heuristic object admits its strongest
    /// [`MAX_TABLES_PER_OBJECT`] tables (K4), outside the reserve once churn
    /// has retired slots (initial builds keep full capacity;
    /// Inventory/Counters Named keep no reserve). A recognized proxy closure
    /// array is decided after every provider: an
    /// unnamed one admits only its published tables (Route A), while an
    /// operator-named one keeps its reserve-capped leading-templates prefix
    /// (whole first when late-start) — the prefix never takes the
    /// [`shared_scope_reserve`] slots, so at least the reserve (128 of 512
    /// slots) stays free and one later standard function list (at most 104
    /// entries) always fits. A second later provider may not fit; it is
    /// refused by name with the `--exclude-module` remedy.
    #[default]
    Named,
    /// Cgroup or system scope without `--module` (GT-5). Every process in
    /// scope competes for one budget, so first-come admission let long-lived
    /// ambient processes decide what a capture could see: a desktop's
    /// `libp11-kit` took a 410-endpoint prefix of its closure array and the
    /// provider the operator cared about was refused. Admission here is
    /// value-ordered — operator-attested (`--manifest`) modules, then
    /// providers with a corroborated table, then heuristic providers,
    /// smallest fresh demand first within each class, and proxy closure
    /// arrays last, ties ordered by `(dev, inode)` so the admitted set
    /// never depends on discovery order.
    /// Operator-attested modules are admitted whole or not at all, as are
    /// Inventory/Counters/broad modules under their complete-union rule; a
    /// Detailed closure array admits only its published tables when unnamed
    /// (Route A) and takes the same reserve-capped leading-templates prefix
    /// a named scope admits when operator-named (JK-22a), and any other
    /// Detailed provider refused whole retries as its leading-tables prefix
    /// with a named partial gap (JK-22a) — whole refusal stays only when not
    /// even the strongest table fits within its reserve-aware budget, or
    /// when its corroborated (published) tables together do not fit.
    /// Uncorroborated modules leave [`shared_scope_reserve`] slots free.
    Shared,
}

/// The share of a shared-scope capture's slot budget that uncorroborated
/// modules — heuristic providers and proxy closure arrays — may not take,
/// so a provider whose table is corroborated later in the capture (by a live
/// `C_GetFunctionList` return, an interface or its exports) still fits.
///
/// A quarter, as the GT-5 review proposed. On the 2,112-slot release build it
/// is 528 slots, while the other 1,584 still hold what a desktop maps
/// ambiently — several providers over. It never drops below one whole
/// largest standard table (see [`shared_scope_reserve`]), so it keeps its
/// meaning for smaller budgets (128 of 512 on the comparison build).
pub(crate) const SHARED_SCOPE_RESERVE_PERCENT: usize = 25;

/// Entries of the largest standard function list (PKCS#11 3.2).
const LARGEST_STANDARD_TABLE_ENTRIES: usize = 104;

/// Slots a shared-scope plan keeps free of uncorroborated modules.
pub(crate) fn shared_scope_reserve(capacity: usize) -> usize {
    (capacity * SHARED_SCOPE_RESERVE_PERCENT / 100)
        .max(LARGEST_STANDARD_TABLE_ENTRIES)
        .min(capacity)
}

/// One function table a module published.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct TableSummary {
    /// `[major, minor]` of the `CK_VERSION` header the table carries.
    pub version: (u8, u8),
    /// Entries with a usable target; the unusable ones are in `skipped`.
    pub entries: usize,
    /// "scan" | "manifest".
    pub source: &'static str,
    /// Exact object-relative location of the table's version word, when the
    /// table was decoded from mapped bytes. `None` for manifest tables (the
    /// manifest records entry offsets, not table locations) and for tables
    /// decoded where no file owner could be proven.
    pub file_offset: Option<u64>,
    /// Strongest publication evidence behind this table: "interface" (named by
    /// an interface triple), "live_return" (returned by a live provider
    /// export), "manifest" (operator-authoritative), "exports" (every
    /// standard name the object itself exports sits exactly at its ordinal's
    /// target, except an interposed `C_GetFunctionList` bootstrap the
    /// linker resolved by name), or "heuristic" (bare decode with no
    /// linkage — its names are presented as `unknown`). Every
    /// non-heuristic linkage names the table; none of them gives a scan
    /// target semantic authority.
    pub linkage: &'static str,
    /// Ordinals whose target is exactly the same-named `.dynsym` definition
    /// in the table's own object, plus an interposed `C_GetFunctionList`
    /// bootstrap the linker resolved by name. `None` for manifest tables,
    /// which are not compared.
    pub exports_agreeing: Option<usize>,
}

/// One module that contributed targets to this plan.
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleSummary {
    pub id: ModuleId,
    pub object: PinnedObjectId,
    pub key: ObjectKey,
    pub path: String,
    pub tables: Vec<TableSummary>,
    /// The most interfaces any one source saw, never the sum across sources —
    /// two sources describing one provider both count its interfaces.
    pub interfaces: usize,
    /// `"scan"`, `"manifest"`, `"prearm"`, or a canonical `+`-joined
    /// combination (`join_source`).
    pub source: &'static str,
    /// Whether a second discovery source agreed with this one (spec §4.12).
    pub corroborated: bool,
    /// This module's own entries with no attachable target, and why — the same
    /// records as `AttachPlan::skipped`, attributed to the module that
    /// published them so a report can say *which* provider lost entries.
    pub skipped: Vec<Skipped>,
    /// The deciding admission class label (`operator`, `corroborated`,
    /// `heuristic`, `closure_array`), so renderers can tell a forwarding
    /// layer from a provider without reimplementing classification.
    /// `None` on paths that never classified (count-only replication).
    pub admission_class: Option<&'static str>,
}

/// Per-surface discovery provenance, carried through to evidence so a
/// manifest that never finished walking a surface can't be reported as a
/// complete capture just because its (empty) function list produced no
/// skips or aliases.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct SurfaceSummary {
    /// Short human label for the surface (legacy table or interface name).
    pub source: String,
    pub walk: String,
    pub acquisition: String,
    pub functions: usize,
}

/// A surface label for capture output. Never the interface's recorded name:
/// those bytes were read out of a provider's memory, and capture output does not
/// carry provider byte strings (spec §4.3, `docs/privacy/allowlist-v1.md`) —
/// `p11scope inspect` is where names are shown. The classification is what a
/// reader can act on anyway, and it stays honest for the corroborated case,
/// where the recorded name was alternate, null or unreadable.
///
/// `pub(crate)` so a renderer's test can assert against the real label rather
/// than one it made up.
pub(crate) fn source_label(s: &SurfaceSource) -> String {
    match s {
        SurfaceSource::LegacyFunctionList => "legacy_function_list".into(),
        SurfaceSource::Interface {
            index,
            classification,
            ..
        } => format!(
            "interface[{index}] {}",
            match classification {
                InterfaceClassification::ExactStandard => "exact_standard",
                InterfaceClassification::CorroboratedStandardPrefix =>
                    "corroborated_standard_prefix",
            }
        ),
    }
}

fn acquisition_label(a: &Acquisition) -> String {
    match a {
        Acquisition::Ok => "ok".into(),
        Acquisition::Absent => "absent".into(),
        Acquisition::Empty => "empty".into(),
        Acquisition::Error { detail } => format!("error: {detail}"),
    }
}

/// Unresolved heuristic (scan-decoded, uncorroborated) tables admitted per
/// object, strongest publication evidence first. The scan admits any plausible
/// version word, so one object can decode dozens of lookalike tables (p11-kit
/// decodes 64 closure templates); the cap bounds one object's unresolved
/// slots to `MAX_TABLES_PER_OBJECT * 104 = 416`, inside the 512 slot ceiling,
/// while the spill is reported as `uncorroborated_candidates` instead of
/// refusing the module. Corroborated/published scan tables (interface-linked,
/// manifest/live-return supported) bypass this cap, subject only to the global
/// budget with atomic whole-module refusal. Manifest tables are
/// operator-authoritative and never capped.
///
/// Task 1.6 experiment: broad admission (`P11SCOPE_BROAD_ADMIT=1`) lifts this
/// cap for validated tables — every validated table admits until the global
/// budget, and the first table that does not fit refuses the module whole
/// (the `spent` arm below). Validation is unchanged: only decoder-accepted
/// tables reach `merge`, broad or not.
pub(crate) const MAX_TABLES_PER_OBJECT: usize = 4;

#[derive(Debug, Clone, PartialEq)]
pub struct AttachPlan {
    pub slots: Vec<Slot>,
    pub modules: Vec<ModuleSummary>,
    /// Heuristic tables decoded but not admitted: past the per-object cap or
    /// past the remaining global budget. Evidence, never slots — the module
    /// they were decoded from is still admitted on its strongest tables.
    pub uncorroborated_candidates: u64,
    pub skipped: Vec<Skipped>,
    /// Modules the slot ceiling cut short: refused whole, or — for a module
    /// already attached whose growth did not fit — partially covered, its
    /// endpoints kept and its growth omitted (G-03, [`is_growth_omission`]).
    pub modules_skipped: Vec<Skipped>,
    // Exact private owner for each public capacity refusal. Paths remain
    // diagnostic text and never identify capture-lifetime history. The kind
    // travels beside the reason so the engine decides on types, never on
    // wording.
    refused_module_objects: Vec<(PinnedObjectId, Skipped, RefusalKind)>,
    /// Total function records seen across every walked surface.
    pub entries_seen: usize,
    /// One entry per surface, so evidence can see discovery gaps (partial
    /// walks, failed acquisitions) even when they produced no skipped/aliased
    /// function records of their own.
    pub surfaces: Vec<SurfaceSummary>,
    /// Present-but-undecoded vendor interfaces (never walked).
    pub vendor_interfaces: usize,
    /// Outcome of the manifest-level C_GetInterfaceList enumeration.
    pub interface_list: String,
    /// Slots claimed by >=2 modules — count-only, forces PARTIAL (spec §4.7).
    pub module_ambiguous: usize,
    // Exact target -> allocated slot. Retired targets leave this index;
    // an exact reappearance revives its retired position once the engine
    // clears it, else it gets a fresh monotonic slot.
    slot_by_key: BTreeMap<AttachKey, usize>,
    // Exact target -> retired generations (at most one count-only and one
    // semantic retired position), for absence-retired slots only. Remembers
    // where a target was so a later reappearance can revive it once the
    // engine proves its links are gone and its counts final (see
    // `revivable`); never populated for descriptor-replaced slots. An
    // active key may still hold its retired other-shape generation, so a
    // flip-flop keeps both shapes within two generations per key.
    retired_keys: BTreeMap<AttachKey, RetiredPositions>,
    // Absence-retired exact targets the engine cleared for revival this
    // rebuild: their links are physically detached, a drain barrier passed
    // since, and no call is in flight. Recomputed before every live rebuild;
    // merge budgets same-target revival, and same-file cross-ID reclaim
    // (positive file identity), free and extend reoccupies their positions
    // when descriptor and names still match. Same two-generation shape as
    // `retired_keys`: the cleared subset of it, per shape.
    revivable: BTreeMap<AttachKey, RetiredPositions>,
    // Exact bootstrap targets which have not yet acquired table authority.
    provisional_get_function_list: BTreeMap<AttachKey, PinnedObjectId>,
    // Rebuild-only reclaim ticket: each new exact target computed by merge
    // as eligible to reoccupy one retired slot index, one position per key
    // and one key per position. Extend applies exactly this assignment (and
    // clears it), so merge accounting, capacity validation and allocation
    // cannot disagree about what rides free. Empty on committed plans.
    reclaimed: BTreeMap<AttachKey, usize>,
    // Every table ordinal that reached an exact target this capture. Keyed
    // like `slot_by_key`, retained only while the key's cell is live or
    // retired (`prune_capture_memory`): a retired row keeps its ordinals.
    slot_ordinals: BTreeMap<AttachKey, BTreeSet<SlotOrdinal>>,
    // Why an exact target's names stayed unknown: the union of its
    // contributors' reasons, present exactly while the slot's final names
    // are `[UNKNOWN_FUNCTION_NAME]`. An authorized name displaces both
    // `unknown` and its reasons, so a named slot never carries an entry.
    slot_unnamed_reasons: BTreeMap<AttachKey, BTreeSet<UnprovenNames>>,
    // Identity of every pinned object a live or retired slot or live module
    // used, recorded where the pins were in hand and bounded with them.
    object_identities: BTreeMap<PinnedObjectId, TargetObject>,
    // Retired slot indices. Their historical aggregate-map cells remain
    // readable; a cleared same-target revival or same-file cross-ID reclaim
    // takes an index out of this set and receives new links on it.
    retired_slots: BTreeSet<usize>,
    // Capture-lifetime ownership for every allocated aggregate cell. Active
    // topology remains in `slot_by_key` and each slot's current `module_ids`.
    aggregate_owners: Vec<AggregateOwner>,
    // Counter staging consumed these original positions, including inactive
    // published rows and never-published rollback holes. Retention only:
    // the counter directory, not this floor, records publication.
    counter_consumed_end: u32,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    // Build input for refusal text: a metrics capture without an explicit
    // `--counter-mode` names that remedy in provider-refusal reasons. Set
    // once per build; every derivation of the plan carries it.
    counter_hint: bool,
    // Objects present in the capture's first plan input (PA-5 C1): a proxy
    // closure array gets its heuristic prefix only when here (the late-start
    // case); a closure first mapped during the capture admits only its
    // publication-authorized tables. Carried through rebuilds, never grown.
    // Generic object identity only — no provider names, offsets or symbols.
    first_plan_objects: BTreeSet<PinnedObjectId>,
    // Whether the capture's first plan admitted at least one non-closure
    // provider onto a slot (PA-9/C1). A closure without one in the first
    // plan takes no late-start prefix — it is treated like a mid-capture
    // one — so a backend decoded later still fits. Set by an initial build
    // as providers are admitted, carried through rebuilds like
    // `first_plan_objects`.
    first_plan_had_provider: bool,
    // Slots whose semantic authority rests on standard-layout scan
    // evidence only (controller ruling 2026-11-11: mechanisms without
    // --manifest), not on a manifest/confirmed table. Mechanism values
    // read through these slots publish only when they are exact members
    // of the registered CKM_* registry; other values count without
    // their number. Empty for synthetic/manifest plans.
    standard_layout_slots: BTreeSet<u32>,
    // Layout-evidence labels behind `standard_layout_slots`
    // ("interface linkage", "sole complete table", ...), for the one
    // plain coverage note. Static labels only, never provider data.
    standard_layout_evidence: BTreeSet<&'static str>,
    // Slots this lowering re-proved except for scan finished-ness: the
    // table passes the clause-1 core and every other sole-complete or
    // getter-export conjunct, but `tables_scan_finished` is false (a
    // metadata-only loader scan restores retained tables onto a fresh
    // shell it never observed). Carry permission only, consulted solely
    // by `extend_exact_prepared` against the old plan's verified basis
    // for the same exact target — never a grant, so a fresh plan built
    // from an unfinished scan stays count-only. Empty for finished
    // lowerings; remapped with `standard_layout_slots` on every
    // position change, and never carried across a merge except from the
    // fresh rebuilt lowering (a permission always reflects the newest
    // evidence, never superseded history).
    reproven_unfinished_slots: BTreeSet<u32>,
    // Plan fence for the conservative rebuild cursor: every `&mut self`
    // method bumps `mutations` first, and `token` is minted fresh per plan
    // value (`Clone` mints, so whole-plan replacement changes the token).
    // Both are transparent to `PartialEq`.
    mutations: MutationCount,
    token: PlanToken,
}

/// Mutation generation of one [`AttachPlan`] value. Bumped first by every
/// `&mut self` method so the conservative cursor's fence notices in-place
/// writes. Transparent to plan equality.
#[derive(Clone, Copy, Debug, Default)]
struct MutationCount(u64);

impl PartialEq for MutationCount {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl MutationCount {
    fn bump(&mut self) {
        self.0 = self.0.wrapping_add(1);
    }
}

/// Identity of one [`AttachPlan`] value. Minted from a process-wide counter
/// the way `mint_pin_copy_cache_id` mints pin generations; the counter never
/// wraps, and exhaustion (or contention loss) yields [`PLAN_TOKEN_POISON`],
/// which the fence always refuses. `Clone` mints a fresh token, so no
/// whole-plan replacement can replay an old fence. Transparent to plan
/// equality; prints nothing.
// consumed by T4: read only by the plan fence until the graph polls it.
#[allow(dead_code)]
struct PlanToken(u64);

/// Token value the plan fence always refuses: minted only when the token
/// counter is exhausted.
const PLAN_TOKEN_POISON: u64 = u64::MAX;

static NEXT_PLAN_TOKEN: AtomicU64 = AtomicU64::new(0);

impl PlanToken {
    fn mint() -> Self {
        Self(
            NEXT_PLAN_TOKEN
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                    old.checked_add(1)
                })
                .unwrap_or(PLAN_TOKEN_POISON),
        )
    }
}

impl Clone for PlanToken {
    fn clone(&self) -> Self {
        Self::mint()
    }
}

impl Default for PlanToken {
    fn default() -> Self {
        Self::mint()
    }
}

impl PartialEq for PlanToken {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl std::fmt::Debug for PlanToken {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Ok(())
    }
}

/// The one physical attachment identity. A pathname is diagnostic data, not
/// identity: attachment always uses the retained pinned object fd.
#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct AttachKey {
    pub object: PinnedObjectId,
    pub file_offset: u64,
}

impl AttachKey {
    pub(crate) fn of(slot: &Slot) -> Self {
        Self {
            object: slot.object,
            file_offset: slot.file_offset,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ProvisionalGetFunctionList {
    pub(crate) module: ModuleId,
    pub(crate) object: PinnedObjectId,
    pub(crate) object_path: String,
    pub(crate) file_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelectionTableTarget {
    pub(crate) object: PinnedObjectId,
    pub(crate) object_path: String,
    pub(crate) file_offset: u64,
    pub(crate) name: &'static str,
    pub(crate) ordinal: Option<u16>,
    /// Why `name` is unknown, when it is: `Some` exactly when `name` is
    /// `UNKNOWN_FUNCTION_NAME` (no exact-standard v3 query proved it).
    pub(crate) unproven: Option<UnprovenNames>,
    // Foreign targets can acquire this binding only through comparable pins.
    provider: PinnedObjectId,
}

/// One selection table's claims per exact target: the display path,
/// the claimed names, their positions, and why unproven names stay
/// unknown.
struct GroupedSelectionClaims {
    path: String,
    names: BTreeSet<&'static str>,
    ordinals: BTreeSet<u16>,
    unproven: BTreeSet<UnprovenNames>,
}

impl SelectionTableTarget {
    pub(crate) fn provider_local(
        object: PinnedObjectId,
        object_path: String,
        file_offset: u64,
        name: &'static str,
    ) -> Self {
        Self {
            object,
            object_path,
            file_offset,
            name,
            ordinal: standard_ordinal(name),
            unproven: (name == UNKNOWN_FUNCTION_NAME)
                .then_some(UnprovenNames::SelectionWithoutStandardProof),
            provider: object,
        }
    }

    pub(crate) fn from_pinned(
        provider: PinnedObjectId,
        object: PinnedObjectId,
        object_path: String,
        file_offset: u64,
        name: &'static str,
        ordinal: u16,
        pinned: &PinnedObjects,
    ) -> Option<Self> {
        matches!((pinned.abi_for(provider), pinned.abi_for(object)),
            (Some(provider), Some(target)) if provider == target)
        .then_some(Self {
            object,
            object_path,
            file_offset,
            name,
            ordinal: Some(ordinal),
            unproven: (name == UNKNOWN_FUNCTION_NAME)
                .then_some(UnprovenNames::SelectionWithoutStandardProof),
            provider,
        })
    }
}

/// The finite link work induced by one complete rebuilt-plan snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct AttachDelta {
    pub new: Vec<Slot>,
    pub replace: Vec<Slot>,
    pub retire: Vec<Slot>,
}

/// Refusal before counter history is consumed; no native authority is implied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))] // The counter staging adapter is a separate slice.
pub(crate) enum CounterHistoryError {
    Policy,
    Extent,
    Frontier,
    Topology,
}

/// The retired generations remembered for one exact target: at most one
/// count-only and one semantic retired position. A flip-flopping key keeps
/// both shapes, so an exact-shape return reoccupies its own generation
/// instead of burning a fresh slot per alternation, and growth stays
/// capped at two generations per key. An active key may hold memory for
/// its retired other-shape generation; only a position that is still
/// retired, keyed and shaped as remembered is ever revived (see
/// [`RetiredMemory::facts`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RetiredPositions {
    semantic: Option<usize>,
    count_only: Option<usize>,
}

impl RetiredPositions {
    pub(crate) fn get(self, semantic: bool) -> Option<usize> {
        if semantic {
            self.semantic
        } else {
            self.count_only
        }
    }

    /// Whether either remembered generation sits at `position`.
    pub(crate) fn contains(self, position: usize) -> bool {
        self.semantic == Some(position) || self.count_only == Some(position)
    }

    fn set(&mut self, semantic: bool, position: usize) {
        if semantic {
            self.semantic = Some(position);
            if self.count_only == Some(position) {
                self.count_only = None;
            }
        } else {
            self.count_only = Some(position);
            if self.semantic == Some(position) {
                self.semantic = None;
            }
        }
    }

    /// Drops every remembered generation at `position`. Returns whether
    /// nothing is remembered anymore.
    fn clear_position(&mut self, position: usize) -> bool {
        if self.semantic == Some(position) {
            self.semantic = None;
        }
        if self.count_only == Some(position) {
            self.count_only = None;
        }
        self.is_empty()
    }

    fn is_empty(self) -> bool {
        self.semantic.is_none() && self.count_only.is_none()
    }

    /// Every remembered position, semantic first.
    pub(crate) fn iter(self) -> impl Iterator<Item = usize> {
        [self.semantic, self.count_only].into_iter().flatten()
    }

    #[cfg(test)]
    pub(crate) fn at(semantic: bool, position: usize) -> Self {
        let mut remembered = Self::default();
        remembered.set(semantic, position);
        remembered
    }
}

/// Remembers `position` — whose retired slot reads `semantic` — for `key`,
/// keeping the key's remembered other-shape generation.
pub(crate) fn remember_retired(
    memory: &mut BTreeMap<AttachKey, RetiredPositions>,
    key: AttachKey,
    position: usize,
    semantic: bool,
) {
    memory.entry(key).or_default().set(semantic, position);
}

/// Forgets `key`'s remembered generations at `position` (a reclaimed index
/// is active now); generations the key still holds elsewhere stay, and a
/// key with nothing left leaves the memory.
fn forget_memory_at(
    memory: &mut BTreeMap<AttachKey, RetiredPositions>,
    key: &AttachKey,
    position: usize,
) {
    if let Some(remembered) = memory.get_mut(key)
        && remembered.clear_position(position)
    {
        memory.remove(key);
    }
}

/// Keeps the remembered generations `keep` maps to a new position (an
/// excision's compaction or a withdrawal's floor); anything unmapped, and
/// any key left with nothing, leaves the memory.
fn retain_memory(
    memory: &mut BTreeMap<AttachKey, RetiredPositions>,
    keep: impl Fn(usize) -> Option<usize>,
) {
    *memory = memory
        .iter()
        .filter_map(|(key, remembered)| {
            let mut mapped = RetiredPositions::default();
            for (semantic, position) in
                [(true, remembered.semantic), (false, remembered.count_only)]
            {
                if let Some(next) = position.and_then(&keep) {
                    mapped.set(semantic, next);
                }
            }
            (!mapped.is_empty()).then_some((*key, mapped))
        })
        .collect();
}

/// Facts about one retired slot index that decide whether a returning
/// exact target may reoccupy it. Shared by merge accounting, extension
/// capacity validation and extend allocation through [`reclaimable`].
struct RetiredSlotFacts<'a> {
    position: usize,
    key: AttachKey,
    slot: &'a Slot,
    identity: Option<&'a TargetObject>,
}

/// The returning target's side of the reclaim decision.
struct ReclaimTarget<'a> {
    key: AttachKey,
    path: &'a str,
    names: &'a [String],
    descriptor_index: u32,
    semantic_authorized: bool,
    identity: Option<&'a TargetObject>,
}

/// The one reclaim predicate: a returning exact target may reoccupy a
/// retired index only when it is the same exact target, or — for a new pin
/// of the same file — the same file offset, path and names, with a
/// positive file identity match on both sides. A missing identity never
/// reclaims: path names are not identity. A count-only return onto a
/// retired semantic cell (the forward flip) reoccupies it as count-only,
/// the way the kept path keeps a count-only cell's descriptor at zero;
/// it loses nothing, so it reoccupies directly, same-key (names subset)
/// or cross-pin (exact names). A semantic return onto a retired
/// count-only cell (the reverse flip) is not matched here at all: it goes
/// through [`reclaimable_reverse_flip`] and takes a fresh semantic index
/// while the budget has room, so flip-flopping generations keep both
/// shapes within two generations per key. Aggregated ownership is applied
/// separately (a reclaim that would make a semantic cell ambiguous
/// downgrades it to count-only and reports the ambiguity) so merge can
/// account the same set before module IDs are resolved.
fn reclaimable(old: &RetiredSlotFacts<'_>, new: &ReclaimTarget<'_>) -> bool {
    if AttachKey::of(old.slot) != old.key {
        return false;
    }
    if old.key == new.key {
        if old.slot.descriptor_index == new.descriptor_index && old.slot.names == new.names {
            return true;
        }
        // A same-key return that presents no learned names, or only names the
        // retired cell already carried, is the same exact target as a
        // count-only cell: it reoccupies its own retired index instead of
        // burning a fresh one. Extend restores the old authorized names the
        // way the kept path restores them over `unknown`, keeps the cell
        // count-only, and attaches a new link, so the retired cell's
        // descriptor is never applied. Anything wider or different, or any
        // authorized/descriptor-bearing return, stays an exact-shape match
        // only (a semantic return onto a count-only cell is the reverse
        // flip, handled separately).
        return new.descriptor_index == 0
            && !new.semantic_authorized
            && !new.names.is_empty()
            && new
                .names
                .iter()
                .all(|name| name == UNKNOWN_FUNCTION_NAME || old.slot.names.contains(name));
    }
    if old.key.file_offset != new.key.file_offset {
        return false;
    }
    if old.slot.object_path != new.path {
        return false;
    }
    let (Some(old_identity), Some(new_identity)) = (old.identity, new.identity) else {
        return false;
    };
    if old_identity != new_identity
        || old_identity.sha256.is_none()
        || new_identity.sha256.is_none()
    {
        return false;
    }
    // A new pin of the same file reoccupies a retired cell of the
    // same shape, or forward-flips onto a retired semantic cell when
    // the return is count-only: that loses nothing (extend keeps the
    // old authorized names, stays count-only and attaches a new link),
    // so it reoccupies directly. Names stay exact across pins; the
    // reverse flip (a semantic return onto a count-only cell) is
    // matched separately.
    if old.slot.names != new.names {
        return false;
    }
    if old.slot.descriptor_index == new.descriptor_index {
        return true;
    }
    old.slot.descriptor_index != 0
        && new.descriptor_index == 0
        && !new.semantic_authorized
        && !new.names.is_empty()
}

/// The reverse flip: a semantic return onto its own (same key) or its
/// file's (cross-ID new pin) retired count-only cell. Same name rules as
/// [`reclaimable`] — a names subset same-key, exact names across pins —
/// and the same positive file identity match across pins. Callers only
/// reoccupy through this predicate when no fresh semantic index fits, and
/// then report the lowering as a counted capacity lowering.
fn reclaimable_reverse_flip(old: &RetiredSlotFacts<'_>, new: &ReclaimTarget<'_>) -> bool {
    if AttachKey::of(old.slot) != old.key {
        return false;
    }
    if old.slot.descriptor_index != 0 || new.descriptor_index == 0 {
        return false;
    }
    if new.names.is_empty() {
        return false;
    }
    if old.key == new.key {
        return new
            .names
            .iter()
            .all(|name| name == UNKNOWN_FUNCTION_NAME || old.slot.names.contains(name));
    }
    if old.key.file_offset != new.key.file_offset {
        return false;
    }
    if old.slot.object_path != new.path {
        return false;
    }
    let (Some(old_identity), Some(new_identity)) = (old.identity, new.identity) else {
        return false;
    };
    old_identity == new_identity
        && old_identity.sha256.is_some()
        && new_identity.sha256.is_some()
        && old.slot.names == new.names
}

/// Migration predicate for a same-file new pin arriving while the old pin
/// is still active: same offset, path, names, descriptor and a positive
/// file identity match on both sides. Every mismatch fails closed.
fn migration_matches(
    old: &Slot,
    old_identity: Option<&TargetObject>,
    new: &Slot,
    new_identity: Option<&TargetObject>,
) -> bool {
    if old.file_offset != new.file_offset || old.object_path != new.object_path {
        return false;
    }
    if old.descriptor_index != new.descriptor_index || old.names != new.names {
        return false;
    }
    let (Some(old_identity), Some(new_identity)) = (old_identity, new_identity) else {
        return false;
    };
    old_identity == new_identity && old_identity.sha256.is_some() && new_identity.sha256.is_some()
}

/// Retired-slot memory borrowed from a plan (or from merge's
/// [`ExistingAllocation`]) for reclaim decisions.
struct RetiredMemory<'a> {
    revivable: &'a BTreeMap<AttachKey, RetiredPositions>,
    retired_keys: &'a BTreeMap<AttachKey, RetiredPositions>,
    retired_slots: &'a BTreeSet<usize>,
    slots: &'a [Slot],
    identities: &'a BTreeMap<PinnedObjectId, TargetObject>,
}

impl RetiredMemory<'_> {
    /// The retired facts for `old_key`'s remembered `semantic` generation,
    /// or `None` unless that generation is still cleared revivable at its
    /// remembered, still-retired position with a matching key and shape.
    /// Every inconsistency fails closed.
    fn facts(&self, old_key: &AttachKey, semantic: bool) -> Option<RetiredSlotFacts<'_>> {
        let position = self.revivable.get(old_key)?.get(semantic)?;
        if self
            .retired_keys
            .get(old_key)
            .and_then(|remembered| remembered.get(semantic))
            != Some(position)
        {
            return None;
        }
        if !self.retired_slots.contains(&position) {
            return None;
        }
        let slot = self.slots.get(position)?;
        if AttachKey::of(slot) != *old_key || (slot.descriptor_index != 0) != semantic {
            return None;
        }
        Some(RetiredSlotFacts {
            position,
            key: *old_key,
            slot,
            identity: self.identities.get(&slot.object),
        })
    }

    /// The retired facts for the generation of `old_key` remembered at
    /// `position`, with its shape, or `None` when neither generation names
    /// that position. Re-checks a ticketed position against the memory.
    fn facts_at(
        &self,
        old_key: &AttachKey,
        position: usize,
    ) -> Option<(RetiredSlotFacts<'_>, bool)> {
        for semantic in [true, false] {
            if let Some(facts) = self.facts(old_key, semantic)
                && facts.position == position
            {
                return Some((facts, semantic));
            }
        }
        None
    }

    /// Retired generations by `(file offset, path)` for cross-ID candidate
    /// lookup without scanning every revivable key once per new target.
    /// Each entry names its old key and shape; callers match exact-shape
    /// candidates before flip candidates.
    fn cross_index(&self) -> BTreeMap<(u64, &str), Vec<(AttachKey, bool)>> {
        let mut index: BTreeMap<(u64, &str), Vec<(AttachKey, bool)>> = BTreeMap::new();
        for old_key in self.revivable.keys() {
            for semantic in [true, false] {
                let Some(facts) = self.facts(old_key, semantic) else {
                    continue;
                };
                index
                    .entry((old_key.file_offset, facts.slot.object_path.as_str()))
                    .or_default()
                    .push((*old_key, semantic));
            }
        }
        index
    }
}

fn reclaim_target_from_slot<'a>(
    slot: &'a Slot,
    identities: &'a BTreeMap<PinnedObjectId, TargetObject>,
) -> ReclaimTarget<'a> {
    ReclaimTarget {
        key: AttachKey::of(slot),
        path: &slot.object_path,
        names: &slot.names,
        descriptor_index: slot.descriptor_index,
        semantic_authorized: slot.semantic_authorized,
        identity: identities.get(&slot.object),
    }
}

fn target_object_from_summary(
    summary: &crate::discovery::identity::PinnedSummary<'_>,
) -> TargetObject {
    TargetObject {
        dev: (summary.key.device.major, summary.key.device.minor),
        ino: summary.key.inode,
        sha256: (!summary.sha256.is_empty()).then(|| summary.sha256.to_string()),
    }
}

/// The slot shape a key's targets would build when every target survives
/// table admission: one presented name, no aliases, and one authorization
/// value across all of them. Only that robust shape is used for merge's
/// reclaim accounting: any subset of the key's targets then builds exactly
/// the predicted names and descriptor, so merge and extend agree by
/// construction. A key a second group also targets is charged only when
/// `reclaim_tickets` proved every claiming group would build the same
/// count-only shape on its own, so no admission subset can change it.
fn predicted_reclaim_shape<'a>(
    group: &'a [Discovered<'a>],
    key: &AttachKey,
    policy: AdmissionPolicy,
) -> Option<(&'a str, &'a str, u32, bool)> {
    let mut name: Option<&str> = None;
    let mut path: Option<&str> = None;
    let mut authorized: Option<bool> = None;
    let mut seen = false;
    for module in group {
        for target in &module.targets {
            if target.object != key.object || target.file_offset != key.file_offset {
                continue;
            }
            seen = true;
            if !target.aliases.is_empty() {
                return None;
            }
            let presented = presented_name(target.name_authorized, target.name);
            if let Some(known) = name {
                if known != presented {
                    return None;
                }
            } else {
                name = Some(presented);
            }
            if let Some(known) = path {
                if known != target.object_path {
                    return None;
                }
            } else {
                path = Some(target.object_path);
            }
            if let Some(known) = authorized {
                if known != target.semantic_authorized {
                    return None;
                }
            } else {
                authorized = Some(target.semantic_authorized);
            }
        }
    }
    if !seen {
        return None;
    }
    let name = name?;
    let path = path?;
    let authorized = authorized.unwrap_or(false);
    let names = [name.to_string()];
    let (descriptor, _) = crate::kinds::descriptor_index(&names);
    let descriptor = if policy.forces_count_only() || !authorized {
        0
    } else {
        descriptor
    };
    Some((name, path, descriptor, authorized))
}

/// Merge's reclaim accounting: each new key of `group` eligible for one
/// retired position. Each key tries its own exact-shape generation
/// first, then a same-file exact-shape generation, then its own
/// other-shape generation, then a same-file other-shape generation (a
/// semantic return reverse-flips while a count-only return
/// forward-flips onto a retired semantic cell) — but that preference
/// is per key, not across the group: keys are ticketed greedily in
/// sorted-key order, so one key's flip can claim a position another
/// key would have matched exactly. One position per key and one key
/// per position. Reverse-flip tickets ride free here; extend takes a
/// fresh semantic index for them while the budget has room and
/// reoccupies only at capacity, reporting the counted lowering.
/// Forward flips reoccupy directly, same-key or cross-pin.
#[allow(clippy::too_many_arguments)]
fn reclaim_tickets(
    group: &[Discovered<'_>],
    memory: &RetiredMemory<'_>,
    new_identities: &BTreeMap<PinnedObjectId, TargetObject>,
    existing: &BTreeMap<AttachKey, usize>,
    claimed: &BTreeSet<AttachKey>,
    claimed_positions: &BTreeSet<usize>,
    policy: AdmissionPolicy,
    shared_unstable: &BTreeSet<AttachKey>,
) -> BTreeMap<AttachKey, usize> {
    let index = memory.cross_index();
    let mut keys = BTreeSet::new();
    for module in group {
        for target in &module.targets {
            keys.insert(AttachKey {
                object: target.object,
                file_offset: target.file_offset,
            });
        }
    }
    let mut tickets = BTreeMap::new();
    let mut claimed_here = BTreeSet::new();
    for key in keys {
        if existing.contains_key(&key) || claimed.contains(&key) {
            continue;
        }
        // A target a second group also names may build count-only or not
        // depending on whether that group is admitted: the solo shape decides
        // it. Only a proof that every claiming group builds the same
        // count-only shape on its own lets the key ride free; anything else
        // is charged fresh, so a full budget refuses it as a counted gap
        // instead of overrunning the merge charge at extend.
        if shared_unstable.contains(&key) {
            continue;
        }
        let Some((name, path, descriptor, semantic_authorized)) =
            predicted_reclaim_shape(group, &key, policy)
        else {
            continue;
        };
        let names = [name.to_string()];
        let target = ReclaimTarget {
            key,
            path,
            names: &names,
            descriptor_index: descriptor,
            semantic_authorized,
            identity: new_identities.get(&key.object),
        };
        let semantic = descriptor != 0;
        let free = |position: usize| {
            !claimed_positions.contains(&position) && !claimed_here.contains(&position)
        };
        // The key's own exact-shape generation first.
        let mut found = memory
            .facts(&key, semantic)
            .filter(|facts| free(facts.position) && reclaimable(facts, &target))
            .map(|facts| facts.position);
        // Then a same-file exact-shape generation.
        if found.is_none()
            && let Some(candidates) = index.get(&(key.file_offset, path))
        {
            for (old_key, old_semantic) in candidates {
                if *old_semantic != semantic {
                    continue;
                }
                let Some(facts) = memory.facts(old_key, *old_semantic) else {
                    continue;
                };
                if free(facts.position) && reclaimable(&facts, &target) {
                    found = Some(facts.position);
                    break;
                }
            }
        }
        // Then the key's own other-shape generation: a count-only return
        // forward-flips onto its retired semantic cells (lossless, direct);
        // a semantic return reverse-flips (extend prefers a fresh index).
        if found.is_none()
            && let Some(facts) = memory.facts(&key, !semantic)
            && free(facts.position)
        {
            let flip = if semantic {
                reclaimable_reverse_flip(&facts, &target)
            } else {
                reclaimable(&facts, &target)
            };
            if flip {
                found = Some(facts.position);
            }
        }
        // Finally a same-file other-shape generation: a semantic
        // return reverse-flips (extend prefers a fresh index), while a
        // count-only return forward-flips onto a retired semantic cell
        // (lossless, direct).
        if found.is_none()
            && let Some(candidates) = index.get(&(key.file_offset, path))
        {
            for (old_key, old_semantic) in candidates {
                if *old_semantic == semantic {
                    continue;
                }
                let Some(facts) = memory.facts(old_key, *old_semantic) else {
                    continue;
                };
                let flip = if semantic {
                    reclaimable_reverse_flip(&facts, &target)
                } else {
                    reclaimable(&facts, &target)
                };
                if free(facts.position) && flip {
                    found = Some(facts.position);
                    break;
                }
            }
        }
        if let Some(position) = found {
            claimed_here.insert(position);
            tickets.insert(key, position);
        }
    }
    tickets
}

impl AttachPlan {
    /// Whether two plans agree on everything the rebuild derives. The
    /// recorded skip list is excluded: every commit's publication
    /// re-derives it from capture-facts history on both paths, and the
    /// unchanged-tick path reproduces the build-time merge exactly. The
    /// remaining exclusions are rebuild outputs that are pure functions of
    /// the verified build inputs (module refusals, refused surfaces,
    /// decoded-occurrence counts) or carried constants (vendor scalars):
    /// they agree on every rebuild-vs-rebuild steady tick, and the
    /// exclusion bridges only walk-vs-rebuild constructor differences
    /// while reuse state converges. (Token and mutation generations are
    /// transparent to equality by their own impls.)
    pub(crate) fn matches_for_stability(&self, other: &Self) -> bool {
        let mut ours = self.clone();
        let mut theirs = other.clone();
        for plan in [&mut ours, &mut theirs] {
            plan.skipped.clear();
            plan.modules_skipped.clear();
            plan.surfaces.clear();
            plan.entries_seen = 0;
            plan.vendor_interfaces = 0;
            plan.interface_list.clear();
            plan.reclaimed.clear();
        }
        ours == theirs
    }

    /// Object authority for one slot of the sealed plan: the slot must be
    /// current, single-owned, authorized, unambiguous and S1-consistent,
    /// its names must freshly agree, and its frozen cookie must name a
    /// canonical non-NONE object protocol whose function remains among the
    /// slot's names. The frozen cookie is preserved, never reselected.
    #[cfg_attr(not(test), allow(dead_code))] // Slices B/C admit markers from this.
    pub(crate) fn object_slot_eligibility(&self, slot: u32) -> ObjectSlotEligibility {
        let Some(entry) = self.slots.get(slot as usize) else {
            let (_, agreement) = crate::kinds::descriptor_index_with_object_agreement(&[]);
            return ObjectSlotEligibility::Refused {
                reason: SemanticRefusal::IncompleteProvider,
                agreement,
            };
        };
        let (_, agreement) = crate::kinds::descriptor_index_with_object_agreement(&entry.names);
        let refused = |reason| ObjectSlotEligibility::Refused { reason, agreement };
        if entry.index != slot {
            return refused(SemanticRefusal::IncompleteProvider);
        }
        if entry.module_ids.is_empty() {
            return refused(SemanticRefusal::IncompleteProvider);
        }
        if entry.module_ids.len() >= 2 {
            return refused(SemanticRefusal::Descriptor);
        }
        if !entry.semantic_authorized {
            return refused(SemanticRefusal::Unattested);
        }
        if entry.semantic_ambiguous {
            return refused(SemanticRefusal::Descriptor);
        }
        if entry.descriptor_index == 0
            || entry.descriptor_index >= p11scope_ebpf_common::MAX_DESCRIPTORS
        {
            return refused(SemanticRefusal::Descriptor);
        }
        if entry.semantics != crate::kinds::DESCRIPTORS[entry.descriptor_index as usize] {
            return refused(SemanticRefusal::Descriptor);
        }
        if agreement != AliasAgreement::Agree {
            return refused(SemanticRefusal::Descriptor);
        }
        // The frozen cookie is preserved, never reselected: its function
        // must remain among the slot's names with a canonical non-NONE
        // object protocol. Extensions can only narrow, never upgrade.
        let function = entry.descriptor_index - 1;
        if !entry
            .names
            .iter()
            .any(|name| crate::kinds::function_id(name) == Some(function))
        {
            return refused(SemanticRefusal::Descriptor);
        }
        if p11scope_ebpf_common::object_wire::canonical_object_wire(function)
            == p11scope_ebpf_common::object_wire::none_object_wire()
        {
            return refused(SemanticRefusal::Descriptor);
        }
        ObjectSlotEligibility::Eligible {
            descriptor_index: entry.descriptor_index,
        }
    }

    /// Initial subset only: retain descriptor decisions made with every rival
    /// claim still present, then allocate a fresh dense slot space.
    pub(crate) fn attested_subset(
        &self,
        providers: &BTreeSet<PinnedObjectId>,
        degraded: &BTreeSet<AttachKey>,
    ) -> Result<Self, String> {
        if self.counter_consumed_end != 0
            || !self.retired_slots.is_empty()
            || !self.provisional_get_function_list.is_empty()
        {
            return Err("semantic subsets require a fresh initial plan".into());
        }
        let selected: BTreeSet<_> = self
            .modules
            .iter()
            .filter(|module| providers.contains(&module.object))
            .map(|module| module.id)
            .collect();
        let mut slots: Vec<_> = self
            .slots
            .iter()
            .filter(|slot| slot.module_ids.iter().any(|id| selected.contains(id)))
            .cloned()
            .collect();
        let referenced: BTreeSet<_> = slots
            .iter()
            .flat_map(|slot| slot.module_ids.iter().copied())
            .collect();
        let ids: BTreeMap<_, _> = self
            .modules
            .iter()
            .filter(|module| referenced.contains(&module.id))
            .enumerate()
            .map(|(index, module)| (module.id, ModuleId(index as u32)))
            .collect();
        let old_standard: Vec<bool> = slots
            .iter()
            .map(|slot| self.standard_layout_slots.contains(&slot.index))
            .collect();
        let old_reproven: Vec<bool> = slots
            .iter()
            .map(|slot| self.reproven_unfinished_slots.contains(&slot.index))
            .collect();
        for (index, slot) in slots.iter_mut().enumerate() {
            slot.index = index as u32;
            if degraded.contains(&AttachKey::of(slot)) {
                slot.descriptor_index = 0;
                slot.semantics = SlotSemantics::COUNT_ONLY;
                slot.semantic_authorized = false;
                slot.semantic_ambiguous = true;
            }
            for id in &mut slot.module_ids {
                *id = ids[id];
            }
        }
        let mut subset = Self::from_slots_with_policy(slots, AdmissionPolicy::detailed())?;
        subset.modules = self
            .modules
            .iter()
            .filter(|module| referenced.contains(&module.id))
            .cloned()
            .map(|mut module| {
                module.id = ids[&module.id];
                module
            })
            .collect();
        subset.slot_ordinals = self
            .slot_ordinals
            .iter()
            .filter(|(key, _)| subset.slot_by_key.contains_key(key))
            .map(|(key, value)| (*key, value.clone()))
            .collect();
        subset.slot_unnamed_reasons = self
            .slot_unnamed_reasons
            .iter()
            .filter(|(key, _)| subset.slot_by_key.contains_key(key))
            .map(|(key, value)| (*key, value.clone()))
            .collect();
        subset.object_identities = self.object_identities.clone();
        subset.counter_hint = self.counter_hint;
        subset.standard_layout_slots = subset
            .slots
            .iter()
            .enumerate()
            .filter(|(index, slot)| old_standard[*index] && slot.semantic_authorized)
            .map(|(index, _)| index as u32)
            .collect();
        subset.reproven_unfinished_slots = subset
            .slots
            .iter()
            .enumerate()
            .filter(|(index, slot)| {
                old_reproven[*index] && !degraded.contains(&AttachKey::of(slot))
            })
            .map(|(index, _)| index as u32)
            .collect();
        subset.standard_layout_evidence = self.standard_layout_evidence.clone();
        subset.validate_slot_index()?;
        Ok(subset)
    }

    pub fn from_slots(slots: Vec<Slot>) -> Self {
        Self::from_indexed_slots(slots, AdmissionPolicy::detailed())
            .expect("slots must have dense indices and unique exact targets")
    }

    pub fn from_slots_with_policy(
        slots: Vec<Slot>,
        admission_policy: AdmissionPolicy,
    ) -> Result<Self, String> {
        admission_policy.validate_count(slots.len())?;
        let plan = Self::from_indexed_slots(slots, admission_policy)?;
        plan.validate_slot_index()?;
        Ok(plan)
    }

    fn from_indexed_slots(
        slots: Vec<Slot>,
        admission_policy: AdmissionPolicy,
    ) -> Result<Self, String> {
        let mut slot_by_key = BTreeMap::new();
        let aggregate_owners: Vec<_> = slots
            .iter()
            .map(|slot| AggregateOwner::from_module_ids(&slot.module_ids))
            .collect();
        for (position, slot) in slots.iter().enumerate() {
            if slot.index as usize != position {
                return Err(format!(
                    "slot index {} does not match its allocated position {position}",
                    slot.index
                ));
            }
            if slot_by_key.insert(AttachKey::of(slot), position).is_some() {
                return Err("one exact target may occupy one slot".into());
            }
        }
        Ok(Self {
            slots,
            modules: vec![],
            uncorroborated_candidates: 0,
            skipped: vec![],
            modules_skipped: vec![],
            refused_module_objects: vec![],
            entries_seen: 0,
            surfaces: vec![],
            vendor_interfaces: 0,
            interface_list: "absent".into(),
            module_ambiguous: aggregate_owners
                .iter()
                .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
                .count(),
            slot_by_key,
            retired_keys: BTreeMap::new(),
            revivable: BTreeMap::new(),
            provisional_get_function_list: BTreeMap::new(),
            reclaimed: BTreeMap::new(),
            retired_slots: BTreeSet::new(),
            aggregate_owners,
            counter_consumed_end: 0,
            admission_policy,
            admission_scope: AdmissionScope::Named,
            counter_hint: false,
            slot_ordinals: BTreeMap::new(),
            slot_unnamed_reasons: BTreeMap::new(),
            object_identities: BTreeMap::new(),
            first_plan_objects: BTreeSet::new(),
            first_plan_had_provider: false,
            standard_layout_slots: BTreeSet::new(),
            standard_layout_evidence: BTreeSet::new(),
            reproven_unfinished_slots: BTreeSet::new(),
            mutations: MutationCount::default(),
            token: PlanToken::default(),
        })
    }

    /// Whether this slot's semantic authority is standard-layout scan
    /// evidence only (no manifest/confirmed table behind it).
    pub(crate) fn is_standard_layout_slot(&self, slot: u32) -> bool {
        self.standard_layout_slots.contains(&slot)
    }

    /// Number of standard-layout-only slots in this plan.
    pub(crate) fn standard_layout_slot_count(&self) -> u64 {
        self.standard_layout_slots.len() as u64
    }

    /// Slots that cannot produce semantic attribution in this plan:
    /// unauthorized slots, plus authorized slots whose descriptor was
    /// frozen count-only at attach (verified only after probes linked,
    /// so their BPF cookies read no argument). Reporting the frozen
    /// remainder as unverified keeps the named gap and its remedy
    /// honest until an upgrade path lands (review F2, option (c)).
    pub(crate) fn semantic_unverified_slot_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| {
                !slot.semantic_authorized
                    || (slot.descriptor_index == 0 && !slot.semantic_ambiguous)
            })
            .count()
    }

    /// Layout-evidence labels behind the standard-layout slots.
    pub(crate) fn standard_layout_evidence(&self) -> Vec<&'static str> {
        self.standard_layout_evidence.iter().copied().collect()
    }

    /// Every table ordinal that reached this slot's exact target, sorted.
    pub(crate) fn ordinals_of(&self, slot: &Slot) -> Vec<SlotOrdinal> {
        self.slot_ordinals
            .get(&AttachKey::of(slot))
            .map(|ordinals| ordinals.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Why this slot's names stayed unknown, as stable schema tokens,
    /// sorted. Empty unless the slot's names are `[UNKNOWN_FUNCTION_NAME]`.
    pub(crate) fn unnamed_reasons_of(&self, slot: &Slot) -> Vec<&'static str> {
        // Extend surgery can leave a retired unknown slot and a fresh
        // named slot sharing one AttachKey while the key-keyed reasons
        // map keeps the unknown sibling's entry (the retain covers
        // retired positions too). Gate on this slot's own names so a
        // named row never borrows its sibling's reasons.
        if slot.names.as_slice() != [UNKNOWN_FUNCTION_NAME] {
            return Vec::new();
        }
        self.slot_unnamed_reasons
            .get(&AttachKey::of(slot))
            .map(|reasons| reasons.iter().copied().map(UnprovenNames::token).collect())
            .unwrap_or_default()
    }

    /// Test-only read of the standard-layout slot set, so carry twins
    /// can assert the verified basis before driving the re-proof.
    #[cfg(test)]
    pub(crate) fn standard_layout_slots_for_test(&self) -> &BTreeSet<u32> {
        &self.standard_layout_slots
    }

    /// Test-only: drops every unnamed-reason entry, so counter-staging
    /// twins can compare the same plan with and without reasons.
    #[cfg(test)]
    pub(crate) fn strip_unnamed_reasons_for_test(&mut self) {
        self.mutations.bump();
        self.slot_unnamed_reasons.clear();
    }

    /// Drops unnamed-reason entries no surviving slot can read. An
    /// entry stays only while some slot under its key still names
    /// `unknown` — retired rows keep rendering, so they count too.
    /// Shared by extend surgery and the unlinked-cell give-backs so
    /// the map cannot outlive its rows.
    fn retain_readable_unnamed_reasons(&mut self) {
        let unknown_keys: BTreeSet<AttachKey> = self
            .slots
            .iter()
            .filter(|slot| slot.names.as_slice() == [UNKNOWN_FUNCTION_NAME])
            .map(AttachKey::of)
            .collect();
        self.slot_unnamed_reasons
            .retain(|key, _| unknown_keys.contains(key));
    }

    /// Borrow presentation metadata before reserving its eventual owned copy.
    pub(crate) fn borrowed_ordinals_of(
        &self,
        slot: &Slot,
    ) -> impl Iterator<Item = SlotOrdinal> + '_ {
        self.slot_ordinals
            .get(&AttachKey::of(slot))
            .into_iter()
            .flat_map(|ordinals| ordinals.iter().copied())
    }

    pub(crate) fn ordinal_count(&self, slot: &Slot) -> usize {
        self.slot_ordinals
            .get(&AttachKey::of(slot))
            .map_or(0, BTreeSet::len)
    }

    /// The pinned identity of the object this slot attaches into, when the
    /// plan was built with the pins in hand.
    pub(crate) fn target_object_of(&self, slot: &Slot) -> Option<TargetObject> {
        self.object_identities.get(&slot.object).cloned()
    }

    pub(crate) fn borrowed_target_object_of(&self, slot: &Slot) -> Option<&TargetObject> {
        self.object_identities.get(&slot.object)
    }

    /// The one display label for `slot` ([`presented_label`]).
    pub(crate) fn label_of(&self, slot: &Slot) -> String {
        presented_label(&slot.names, &self.ordinals_of(slot), slot.file_offset)
    }

    /// Records the pinned identity of every object a slot or module of this
    /// plan uses. Called wherever a plan is built from pins, so a later
    /// report can identify a target even after its pin retires.
    fn note_object_identities(&mut self, pinned: &PinnedObjects) {
        self.mutations.bump();
        let objects: BTreeSet<PinnedObjectId> = self
            .slots
            .iter()
            .map(|slot| slot.object)
            .chain(self.modules.iter().map(|module| module.object))
            .collect();
        for id in objects {
            if let Some(summary) = pinned.summary(id) {
                self.object_identities.insert(
                    id,
                    TargetObject {
                        dev: (summary.key.device.major, summary.key.device.minor),
                        ino: summary.key.inode,
                        sha256: (!summary.sha256.is_empty()).then(|| summary.sha256.to_string()),
                    },
                );
            }
        }
    }

    pub const fn admission_policy(&self) -> AdmissionPolicy {
        self.admission_policy
    }

    pub const fn admission_scope(&self) -> AdmissionScope {
        self.admission_scope
    }

    /// Re-admit this plan's exact slots under a counter budget, preserving
    /// slots, activity, modules and evidence. Rebuilds do not preserve the
    /// policy: `rebuild_discovered` always lowers a Detailed plan, so Engine
    /// callers that need Counters must re-admit the retained plan afterwards
    /// (counter starts do this via `restore_counters_policy_after_retain`).
    pub(crate) fn with_counters_policy(
        &self,
        budget: crate::capacity::CounterBudget,
    ) -> Result<Self, String> {
        budget.validate_count(self.slots.len())?;
        let mut next = self.clone();
        next.admission_policy = AdmissionPolicy::Counters(budget);
        Ok(next)
    }

    /// Shed every slot's argument-read authority ahead of counter
    /// re-admission: descriptor, semantics and authorization back to
    /// count-only, identities and names untouched. Counter captures
    /// never read arguments, so a manifest-authorized discovery plan
    /// converts losslessly. [`with_counters_policy`](Self::with_counters_policy)
    /// keeps its preserving contract: a semantic plan handed to it
    /// directly still fails Counters validation downstream.
    pub(crate) fn demote_slots_to_count_only(&mut self) {
        self.mutations.bump();
        for slot in &mut self.slots {
            slot.descriptor_index = 0;
            slot.semantics = SlotSemantics::COUNT_ONLY;
            slot.semantic_authorized = false;
        }
    }

    /// The one counter re-admission triple both engine sites share:
    /// validate the budget before any mutation (a refusal leaves the
    /// plan untouched), shed argument-read authority counters never
    /// use, then flip to the Counters policy. A future site that
    /// admits counters must call this, never the preserving
    /// [`with_counters_policy`](Self::with_counters_policy) directly.
    pub(crate) fn admit_counters_under_budget(
        &mut self,
        budget: crate::capacity::CounterBudget,
    ) -> Result<(), String> {
        budget.validate_count(self.slots.len())?;
        self.demote_slots_to_count_only();
        *self = self.with_counters_policy(budget)?;
        Ok(())
    }

    /// Restore the staged counter prefix on a freshly rebuilt plan, which
    /// always starts unconsumed. The caller passes the committed staged
    /// length (the directory high-water); lengths past the slots refuse.
    pub(crate) fn adopt_counter_consumed(&mut self, consumed: u32) -> Result<(), String> {
        if consumed as usize > self.slots.len() {
            return Err(format!(
                "counter staged prefix {consumed} exceeds {} plan slots",
                self.slots.len()
            ));
        }
        self.counter_consumed_end = consumed;
        Ok(())
    }

    /// Exclusive end of consumed counter history, independent of publication.
    #[cfg_attr(not(test), allow(dead_code))] // The counter staging adapter is a separate slice.
    pub(crate) const fn counter_consumed_end(&self) -> u32 {
        self.counter_consumed_end
    }

    /// Consume the complete fresh tail of this same historical plan exactly
    /// once. The caller must finish charged topology/provider/commit-absence
    /// preflight first and acquire this floor before directory/native mutation.
    /// This allocation-free port grants no map, link or publication authority.
    /// Rollback deactivates failed cells without refunding their positions;
    /// previously published cells likewise survive later inactivity.
    #[cfg_attr(not(test), allow(dead_code))] // The counter staging adapter is a separate slice.
    pub(crate) fn consume_counter_extent(
        &mut self,
        first: u32,
        end: u32,
    ) -> Result<(), CounterHistoryError> {
        self.mutations.bump();
        let AdmissionPolicy::Counters(budget) = self.admission_policy else {
            return Err(CounterHistoryError::Policy);
        };
        if first >= end
            || end as usize != self.slots.len()
            || u64::from(end) > budget.endpoint_limit()
        {
            return Err(CounterHistoryError::Extent);
        }
        if first != self.counter_consumed_end {
            return Err(CounterHistoryError::Frontier);
        }
        if self.slots.iter().enumerate().any(|(position, slot)| {
            slot.index as usize != position
                || (position >= first as usize && !self.is_active(slot.index))
        }) {
            return Err(CounterHistoryError::Topology);
        }
        self.counter_consumed_end = end;
        Ok(())
    }

    /// Rebuilds the one complete, capacity-aware snapshot a live caller passes
    /// unchanged to [`Self::extend_exact`]. Historical allocations remain
    /// reserved; active exact keys consume no additional slot.
    pub fn rebuild_from_sources(
        &self,
        scanned: &[ReconciledModule],
        manifests: &[Manifest],
        pinned: &PinnedObjects,
    ) -> AttachPlan {
        self.rebuild_from_sources_broad(scanned, manifests, pinned, false)
    }

    /// Test-only rebuild with explicit returning-object identities: the
    /// production path reads them from the pins in hand, while unit tests
    /// inject the same facts directly so the fail-closed cross-ID predicate
    /// is exercised without live pins.
    #[cfg(test)]
    pub(crate) fn rebuild_from_sources_with_identities(
        &self,
        scanned: &[ReconciledModule],
        manifests: &[Manifest],
        new_identities: &BTreeMap<PinnedObjectId, TargetObject>,
    ) -> AttachPlan {
        let owned = self.active_keys_by_owner();
        let mut rebuilt = build_from_sources_with(
            scanned,
            manifests,
            &[],
            |_, _| None,
            |_, _| false,
            None,
            Some(new_identities),
            ExistingAllocation {
                slots: self.slots.len(),
                active: &self.slot_by_key,
                revivable: &self.revivable,
                retired_keys: &self.retired_keys,
                retired_slots: &self.retired_slots,
                prior_slots: &self.slots,
                prior_identities: &self.object_identities,
                owned: &owned,
                first_plan: Some(&self.first_plan_objects),
                first_plan_had_provider: self.first_plan_had_provider,
            },
            false,
            self.admission_policy,
            self.admission_scope,
            false,
        );
        rebuilt.object_identities.extend(
            new_identities
                .iter()
                .map(|(id, facts)| (*id, facts.clone())),
        );
        rebuilt
    }

    /// Task 1.6 experiment: `broad_admit` lifts the per-object heuristic cap
    /// and refuses a module whole unless every validated table fits. Only the
    /// engine's broad pass sets this; every other caller keeps `false`.
    pub fn rebuild_from_sources_broad(
        &self,
        scanned: &[ReconciledModule],
        manifests: &[Manifest],
        pinned: &PinnedObjects,
        broad_admit: bool,
    ) -> AttachPlan {
        self.rebuild_from_sources_broad_with_prearm(
            scanned,
            manifests,
            &[],
            pinned,
            broad_admit,
            false,
        )
    }

    /// [`rebuild_from_sources_broad`] plus resolved `--prearm-module` pieces
    /// (packet 6.13), so live rebuilds keep pre-armed modules. An empty
    /// slice rebuilds exactly the old plan.
    pub fn rebuild_from_sources_broad_with_prearm(
        &self,
        scanned: &[ReconciledModule],
        manifests: &[Manifest],
        prearm: &[PrearmPlanPiece],
        pinned: &PinnedObjects,
        broad_admit: bool,
        counter_hint: bool,
    ) -> AttachPlan {
        let (pinned_id, compatible) = pinned_manifest_lookups(pinned);
        let mut rebuilt = self.rebuild_from_sources_with(
            scanned,
            manifests,
            prearm,
            pinned_id,
            compatible,
            Some(pinned),
            broad_admit,
            self.admission_policy,
            counter_hint,
        );
        rebuilt.note_object_identities(pinned);
        rebuilt
    }

    #[allow(clippy::too_many_arguments)]
    fn rebuild_from_sources_with(
        &self,
        scanned: &[ReconciledModule],
        manifests: &[Manifest],
        prearm: &[PrearmPlanPiece],
        pinned_id: impl FnMut(ObjectKey, &str) -> Option<PinnedObjectId>,
        compatible: impl FnMut(PinnedObjectId, PinnedObjectId) -> bool,
        pinned: Option<&PinnedObjects>,
        broad_admit: bool,
        admission_policy: AdmissionPolicy,
        counter_hint: bool,
    ) -> AttachPlan {
        let owned = self.active_keys_by_owner();
        let mut rebuilt = build_from_sources_with(
            scanned,
            manifests,
            prearm,
            pinned_id,
            compatible,
            pinned,
            None,
            ExistingAllocation {
                slots: self.slots.len(),
                active: &self.slot_by_key,
                revivable: &self.revivable,
                retired_keys: &self.retired_keys,
                retired_slots: &self.retired_slots,
                prior_slots: &self.slots,
                prior_identities: &self.object_identities,
                owned: &owned,
                first_plan: Some(&self.first_plan_objects),
                first_plan_had_provider: self.first_plan_had_provider,
            },
            broad_admit,
            admission_policy,
            self.admission_scope,
            counter_hint,
        );
        // Record the returning objects' pinned identities before provisional
        // seeding, so cross-ID seed reclaim can require a positive match on
        // both sides exactly like table reclaim.
        if let Some(pinned) = pinned {
            rebuilt.note_object_identities(pinned);
        }
        for (key, object) in &self.provisional_get_function_list {
            if key.object != *object || rebuilt.slot_by_key.contains_key(key) {
                continue;
            }
            let Some(module_id) = rebuilt
                .modules
                .iter()
                .find(|module| module.object == *object)
                .map(|module| module.id)
            else {
                continue;
            };
            let Some(position) = self.slot_by_key.get(key).copied() else {
                continue;
            };
            let Some(slot) = self.slots.get(position) else {
                continue;
            };
            if rebuilt.slots.len() < admission_policy.endpoint_limit() {
                rebuilt
                    .add_provisional_get_function_list(ProvisionalGetFunctionList {
                        module: module_id,
                        object: *object,
                        object_path: slot.object_path.clone(),
                        file_offset: key.file_offset,
                    })
                    .expect("rebuilt provisional provider must remain valid");
            }
        }
        rebuilt
    }

    /// Provider objects attached only through a count-only
    /// `C_GetFunctionList` seed: their function table is not published yet.
    pub(crate) fn provisional_objects(&self) -> impl Iterator<Item = PinnedObjectId> + '_ {
        self.provisional_get_function_list.values().copied()
    }

    pub(crate) fn add_provisional_get_function_list(
        &mut self,
        provisional: ProvisionalGetFunctionList,
    ) -> Result<Option<Slot>, String> {
        self.mutations.bump();
        self.validate_slot_index()?;
        let Some(module) = self
            .modules
            .iter()
            .find(|module| module.id == provisional.module)
        else {
            return Err(format!(
                "provisional C_GetFunctionList names missing module {}",
                provisional.module.0
            ));
        };
        if module.object != provisional.object {
            return Err(format!(
                "provisional C_GetFunctionList module {} names object {:?}, got {:?}",
                provisional.module.0, module.object, provisional.object
            ));
        }
        let key = AttachKey {
            object: provisional.object,
            file_offset: provisional.file_offset,
        };
        if let Some(position) = self.slot_by_key.get(&key).copied()
            && self.is_active(position as u32)
        {
            return Ok(None);
        }
        // View-collapse fix8 F1: a retired seed whose key cleared
        // revivable reoccupies its old cell instead of burning a fresh
        // one per retry — the provisional counterpart of merge revival.
        // Same clearance, same predicate as table reclaim: Detailed
        // policy, still retired at the remembered position, count-only
        // seed shape, and — for a new pin of the same file — the same
        // path, offset and a positive identity match on both sides.
        // Every inconsistency fails closed to a fresh slot below.
        let names = ["C_GetFunctionList".to_string()];
        let reuse = if matches!(self.admission_policy, AdmissionPolicy::Detailed(_))
            && !self.slot_by_key.contains_key(&key)
        {
            let memory = self.retired_memory();
            let target = ReclaimTarget {
                key,
                path: &provisional.object_path,
                names: &names,
                descriptor_index: 0,
                semantic_authorized: false,
                identity: self.object_identities.get(&provisional.object),
            };
            // Seeds are count-only: their own count-only generation
            // first, then a forward flip onto their retired semantic
            // generation, then the same across same-file pins.
            let same = [false, true].into_iter().find_map(|semantic| {
                memory
                    .facts(&key, semantic)
                    .filter(|facts| reclaimable(facts, &target))
                    .map(|facts| (facts.position, key))
            });
            same.or_else(|| {
                [false, true].into_iter().find_map(|semantic| {
                    memory.revivable.keys().find_map(|old_key| {
                        let facts = memory.facts(old_key, semantic)?;
                        reclaimable(&facts, &target).then_some((facts.position, *old_key))
                    })
                })
            })
        } else {
            None
        };
        if let Some((position, old_key)) = reuse {
            // Same slot the fresh path below would build, on the old
            // index: like merge revival, the content is the fresh
            // evidence (seeds carry no learned names or descriptors),
            // only the index is reused.
            let updated = Slot {
                index: position as u32,
                descriptor_index: 0,
                object: provisional.object,
                object_path: provisional.object_path.clone(),
                file_offset: provisional.file_offset,
                names: vec!["C_GetFunctionList".into()],
                aliased: false,
                semantics: SlotSemantics::COUNT_ONLY,
                semantic_authorized: false,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![provisional.module],
            };
            let previous_owner = self.aggregate_owners[position];
            self.aggregate_owners[position] =
                previous_owner.reclaim(AggregateOwner::from_module_ids(&updated.module_ids));
            self.slots[position] = updated.clone();
            self.slot_by_key.insert(key, position);
            self.retired_slots.remove(&position);
            // Cross-ID seed reclaim consumes the old retired key at this
            // position, not just the returning key.
            forget_memory_at(&mut self.retired_keys, &old_key, position);
            forget_memory_at(&mut self.revivable, &old_key, position);
            forget_memory_at(&mut self.retired_keys, &key, position);
            forget_memory_at(&mut self.revivable, &key, position);
            self.provisional_get_function_list
                .insert(key, provisional.object);
            self.module_ambiguous = self
                .aggregate_owners
                .iter()
                .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
                .count();
            return Ok(Some(updated));
        }
        self.admission_policy
            .checked_required(self.slots.len(), 1)
            .map_err(|error| format!("provisional C_GetFunctionList: {error}"))?;
        let slot = Slot {
            index: self.slots.len() as u32,
            descriptor_index: 0,
            object: provisional.object,
            object_path: provisional.object_path,
            file_offset: provisional.file_offset,
            names: vec!["C_GetFunctionList".into()],
            aliased: false,
            semantics: SlotSemantics::COUNT_ONLY,
            semantic_authorized: false,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![provisional.module],
        };
        self.slot_by_key.insert(key, slot.index as usize);
        // An active key leaves the revival memory (view-collapse fix8
        // F1): a fresh cell over a retired key drops the stale retired
        // position, exactly like merge-fresh allocation — otherwise the
        // key would stay both retired and attach-indexed, which
        // validation refuses. The old position stays retired (an
        // anonymous hole); only the key memory moves.
        self.retired_keys.remove(&key);
        self.revivable.remove(&key);
        self.provisional_get_function_list
            .insert(key, provisional.object);
        self.slots.push(slot.clone());
        self.aggregate_owners
            .push(AggregateOwner::Sole(provisional.module));
        Ok(Some(slot))
    }

    /// Adds one complete selection-only table to a rebuilt candidate. Capacity
    /// is checked against capture-lifetime allocations before any candidate
    /// mutation, so a table either contributes every physical target or none.
    pub(crate) fn add_selection_table(
        &mut self,
        allocated: &Self,
        module: ModuleId,
        targets: impl IntoIterator<Item = SelectionTableTarget>,
    ) -> Result<(), String> {
        self.mutations.bump();
        self.validate_slot_index()?;
        allocated.validate_slot_index()?;
        if self.admission_policy != allocated.admission_policy {
            return Err("selection table admission policy does not match allocated plan".into());
        }
        let Some(provider) = self.modules.iter().find(|known| known.id == module) else {
            return Err(format!("selection table names missing module {}", module.0));
        };
        let mut grouped: BTreeMap<AttachKey, GroupedSelectionClaims> = BTreeMap::new();
        for target in targets {
            if target.provider != provider.object {
                return Err(format!(
                    "selection table module {} names object {:?}, got {:?}",
                    module.0, provider.object, target.object
                ));
            }
            let claims = grouped
                .entry(AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .or_insert_with(|| GroupedSelectionClaims {
                    path: target.object_path.clone(),
                    names: BTreeSet::new(),
                    ordinals: BTreeSet::new(),
                    unproven: BTreeSet::new(),
                });
            if target.object_path < claims.path {
                claims.path = target.object_path;
            }
            claims.names.insert(target.name);
            claims.ordinals.extend(target.ordinal);
            claims.unproven.extend(target.unproven);
        }

        // A key this table names loses the merge reclaim ticket it holds:
        // the selection name changes the slot's shape, so the shared
        // reclaim predicate no longer proves it. Project that loss before
        // charging additions, so the fresh slot the rename forces is
        // counted and the table is refused here as a counted gap instead of
        // leaving an uncharged addition for the extension to reject at
        // capacity. The ticket itself drops only with the applied table, so
        // a refused table leaves the candidate exactly as merge built it.
        let renamed: BTreeSet<AttachKey> = grouped
            .keys()
            .filter(|key| self.reclaimed.contains_key(*key))
            .copied()
            .collect();
        // Ticketed keys whose shape this table leaves alone ride free at
        // extend, so a pending reclaim must not be counted as an addition
        // here: near capacity that would refuse a selection table whose
        // reclaims already hold the needed room.
        let ticketed = |key: &AttachKey| self.reclaimed.contains_key(key) && !renamed.contains(key);
        let candidate_additions = self
            .slot_by_key
            .keys()
            .filter(|key| !allocated.slot_by_key.contains_key(key) && !ticketed(key))
            .count();
        let table_additions = grouped
            .keys()
            .filter(|key| {
                !self.slot_by_key.contains_key(key)
                    && !allocated.slot_by_key.contains_key(key)
                    && !ticketed(key)
            })
            .count();
        let pending = self
            .admission_policy
            .checked_required(allocated.slots.len(), candidate_additions)?;
        if self
            .admission_policy
            .checked_required(pending, table_additions)
            .is_err()
        {
            let capacity = self.admission_policy.endpoint_limit();
            let resource = self.admission_policy.capacity_subject();
            return Err(format!(
                "selection table needs {table_additions} more of the {capacity} {resource}; \
                 {pending} are allocated or pending - refusing to attach a prefix"
            ));
        }

        for key in &renamed {
            self.reclaimed.remove(key);
        }
        for (key, claims) in grouped {
            // Selection tables carry no table location, only positions.
            self.slot_ordinals
                .entry(key)
                .or_default()
                .extend(claims.ordinals.into_iter().map(|ordinal| SlotOrdinal {
                    table_file_offset: None,
                    ordinal,
                }));
            if let Some(position) = self.slot_by_key.get(&key).copied() {
                // This table changes the slot's shape, so the reclaim
                // ticket the key held (if any) was dropped and charged
                // above: extend can no longer prove the shared predicate
                // for it.
                // A retired unknown sibling keeps rendering under this
                // key, so the entry stays for it when one exists; named
                // slots read nothing regardless (see
                // `unnamed_reasons_of`).
                let keep_for_sibling = self.slots.iter().enumerate().any(|(index, slot)| {
                    index != position
                        && AttachKey::of(slot) == key
                        && slot.names.as_slice() == [UNKNOWN_FUNCTION_NAME]
                });
                let slot = &mut self.slots[position];
                slot.names
                    .extend(claims.names.into_iter().map(str::to_string));
                slot.names.sort();
                slot.names.dedup();
                // An available naming witness displaces a prior `unknown`.
                drop_transparent_unknown(&mut slot.names);
                // Reasons follow the same rule: an authorized name
                // displaces them, otherwise the selection reason joins.
                if slot.names.as_slice() == [UNKNOWN_FUNCTION_NAME] {
                    self.slot_unnamed_reasons
                        .entry(key)
                        .or_default()
                        .extend(claims.unproven);
                } else if !keep_for_sibling {
                    self.slot_unnamed_reasons.remove(&key);
                }
                slot.aliased |= slot.names.len() >= 2;
                if !slot.module_ids.contains(&module) {
                    slot.module_ids.push(module);
                    slot.module_ids.sort();
                    let previous = self.aggregate_owners[position];
                    let merged = previous.merge(AggregateOwner::Sole(module));
                    self.aggregate_owners[position] = merged;
                    self.module_ambiguous += usize::from(
                        previous != AggregateOwner::Ambiguous
                            && merged == AggregateOwner::Ambiguous,
                    );
                    slot.descriptor_index = 0;
                    slot.semantics = SlotSemantics::COUNT_ONLY;
                    slot.semantic_authorized = false;
                    slot.semantic_ambiguous = true;
                }
                continue;
            }
            let mut names: Vec<_> = claims.names.into_iter().map(str::to_string).collect();
            drop_transparent_unknown(&mut names);
            if names.as_slice() == [UNKNOWN_FUNCTION_NAME] && !claims.unproven.is_empty() {
                // A retired same-key row keeps rendering, so its
                // reasons union with the fresh claim (like extend
                // surgery) instead of being replaced by it.
                self.slot_unnamed_reasons
                    .entry(key)
                    .or_default()
                    .extend(claims.unproven);
            }
            let slot = Slot {
                index: self.slots.len() as u32,
                descriptor_index: 0,
                object: key.object,
                object_path: claims.path,
                file_offset: key.file_offset,
                aliased: names.len() >= 2,
                names,
                semantics: SlotSemantics::COUNT_ONLY,
                semantic_authorized: false,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![module],
            };
            self.slot_by_key.insert(key, slot.index as usize);
            self.slots.push(slot);
            self.aggregate_owners.push(AggregateOwner::Sole(module));
        }
        Ok(())
    }

    /// True while this slot still accepts probes. Retired slots remain in
    /// `slots` so their already-collected aggregate-map cells stay stable.
    pub fn is_active(&self, slot: u32) -> bool {
        let position = slot as usize;
        position < self.slots.len() && !self.retired_slots.contains(&position)
    }

    /// Retired slot positions, for the engine's revival refresh.
    pub(crate) fn retired_slots(&self) -> &BTreeSet<usize> {
        &self.retired_slots
    }

    /// Absence-retired exact targets by retired generation, for the
    /// engine's revival refresh.
    pub(crate) fn retired_keys(&self) -> &BTreeMap<AttachKey, RetiredPositions> {
        &self.retired_keys
    }

    /// Retired targets cleared for same-target revival this rebuild.
    /// Test-only: production writes clearance wholesale via
    /// [`Self::set_revivable`] and reads it through merge.
    #[cfg(test)]
    pub(crate) fn revivable(&self) -> &BTreeMap<AttachKey, RetiredPositions> {
        &self.revivable
    }

    /// Replaces the revival clearance wholesale; the engine recomputes
    /// it after every candidate application. A no-op when unchanged, so
    /// the plan fence never trips on an identical clearance.
    pub(crate) fn set_revivable(&mut self, revivable: BTreeMap<AttachKey, RetiredPositions>) {
        if self.revivable == revivable {
            return;
        }
        self.mutations.bump();
        self.revivable = revivable;
    }

    /// Retired-slot memory of this plan, for the shared reclaim predicate.
    fn retired_memory(&self) -> RetiredMemory<'_> {
        RetiredMemory {
            revivable: &self.revivable,
            retired_keys: &self.retired_keys,
            retired_slots: &self.retired_slots,
            slots: &self.slots,
            identities: &self.object_identities,
        }
    }

    /// Whether reusing `position` for `slot` would newly merge its aggregate
    /// owner to ambiguous while the slot is semantic. Such a reuse would
    /// lower a linked cell to count-only, so migration refuses it (the old
    /// cell retires and the returning target takes a fresh index) and reclaim
    /// prefers a fresh index unless the fresh charge would be refused.
    fn reuse_makes_new_ambiguity(
        &self,
        position: usize,
        rebuilt: &AttachPlan,
        slot: &Slot,
    ) -> bool {
        if slot.descriptor_index == 0 {
            return false;
        }
        let previous = self
            .aggregate_owners
            .get(position)
            .copied()
            .unwrap_or(AggregateOwner::Unowned);
        let candidate = if rebuilt.slot_is_module_ambiguous(slot.index) {
            AggregateOwner::Ambiguous
        } else {
            AggregateOwner::from_module_ids(&slot.module_ids)
        };
        previous != AggregateOwner::Ambiguous
            && previous.reclaim(candidate) == AggregateOwner::Ambiguous
    }

    /// The exact retired-index assignment extend will apply. Every ticket is
    /// re-checked against the shared predicate with the rebuilt slot's
    /// actual facts and actual shape, at one position per key and one key
    /// per position, so validation counts exactly what allocation
    /// reoccupies. Returns the assignment and the number of rebuilt active
    /// targets that need a fresh index, computed with the same capacity
    /// check extend uses.
    ///
    /// Keys that migrate onto an active index are excluded (migration takes
    /// precedence: it leaves no retired cell and no detach gap). An
    /// exact-shape reclaim reoccupies directly, as does a count-only return
    /// onto a retired semantic cell (the forward flip loses nothing). A
    /// semantic return onto a retired count-only cell (the reverse flip)
    /// prefers a fresh index that keeps the descriptor while the final
    /// allocation still fits, exactly like a reclaim that would newly make
    /// a semantic cell ambiguous. The mandatory additions are counted
    /// first: a later-merged fresh key (a provider built after this one, a
    /// selection table's new key) has already been charged by merge, so the
    /// preference may only take room beyond `slots + mandatory`. Only when
    /// that fresh charge would be refused does a preferred reclaim
    /// reoccupy the retired index as count-only (still counted, reported
    /// ambiguous, or — for a reverse flip — as a counted capacity
    /// lowering).
    fn reclaim_assignment(
        &self,
        rebuilt: &AttachPlan,
        migrated: &BTreeMap<AttachKey, usize>,
    ) -> (BTreeMap<AttachKey, usize>, usize) {
        let revival_allowed = matches!(self.admission_policy, AdmissionPolicy::Detailed(_));
        let memory = self.retired_memory();
        let capacity = self.admission_policy.endpoint_limit();
        let mut assigned = BTreeMap::new();
        let mut claimed_positions = BTreeSet::new();
        let mut mandatory = 0usize;
        let mut preferred: Vec<(AttachKey, usize)> = Vec::new();
        for slot in &rebuilt.slots {
            if !rebuilt.is_active(slot.index) {
                continue;
            }
            let key = AttachKey::of(slot);
            if self.slot_by_key.contains_key(&key) || migrated.contains_key(&key) {
                continue;
            }
            let position = if revival_allowed {
                rebuilt.reclaimed.get(&key).copied()
            } else {
                None
            };
            let Some(position) = position else {
                mandatory += 1;
                continue;
            };
            if claimed_positions.contains(&position) {
                mandatory += 1;
                continue;
            }
            let Some(old_slot) = memory.slots.get(position) else {
                mandatory += 1;
                continue;
            };
            let old_key = AttachKey::of(old_slot);
            let Some((facts, old_semantic)) = memory.facts_at(&old_key, position) else {
                mandatory += 1;
                continue;
            };
            let target = reclaim_target_from_slot(slot, &rebuilt.object_identities);
            let new_semantic = slot.descriptor_index != 0;
            if new_semantic == old_semantic {
                if !reclaimable(&facts, &target) {
                    mandatory += 1;
                    continue;
                }
                claimed_positions.insert(position);
                if self.reuse_makes_new_ambiguity(position, rebuilt, slot) {
                    preferred.push((key, position));
                } else {
                    assigned.insert(key, position);
                }
            } else if !new_semantic {
                // The forward flip: a count-only return onto a retired
                // semantic cell reoccupies it directly (a count-only cell
                // can never newly merge to ambiguous).
                if !reclaimable(&facts, &target) {
                    mandatory += 1;
                    continue;
                }
                claimed_positions.insert(position);
                assigned.insert(key, position);
            } else {
                // The reverse flip: a semantic return onto a retired
                // count-only cell takes a fresh semantic index while the
                // budget has room, and reoccupies as a counted capacity
                // lowering only at capacity.
                if !reclaimable_reverse_flip(&facts, &target) {
                    mandatory += 1;
                    continue;
                }
                claimed_positions.insert(position);
                preferred.push((key, position));
            }
        }
        // Only room the mandatory additions leave may hold a preferred fresh
        // index: `slots + mandatory + preferred < capacity`. Everything else
        // reoccupies its retired index as a counted count-only ambiguity or
        // capacity lowering, so no later-charged addition is ever left
        // without its index.
        let mut preferred_count = 0usize;
        for (key, position) in preferred {
            if self
                .slots
                .len()
                .saturating_add(mandatory)
                .saturating_add(preferred_count)
                < capacity
            {
                preferred_count += 1;
            } else {
                assigned.insert(key, position);
            }
        }
        (assigned, mandatory + preferred_count)
    }

    /// Both exact-reuse assignments and the fresh-addition count extend will
    /// allocate, computed together so capacity validation and allocation
    /// apply one decision.
    fn reuse_assignments(
        &self,
        rebuilt: &AttachPlan,
    ) -> (
        BTreeMap<AttachKey, usize>,
        BTreeMap<AttachKey, usize>,
        usize,
    ) {
        let migrated = self.migration_assignment(rebuilt);
        let (reclaimed, additions) = self.reclaim_assignment(rebuilt, &migrated);
        (migrated, reclaimed, additions)
    }

    /// The exact active-index migration assignment extend will apply: a
    /// new pin of the same file reuses the still-active index in place,
    /// with no retire/new delta. One old position per new key and one new
    /// key per old position (first match in rebuilt slot order).
    fn migration_assignment(&self, rebuilt: &AttachPlan) -> BTreeMap<AttachKey, usize> {
        let mut index: BTreeMap<(u64, &str), Vec<(AttachKey, &Slot)>> = BTreeMap::new();
        for slot in &rebuilt.slots {
            if !rebuilt.is_active(slot.index) {
                continue;
            }
            index
                .entry((slot.file_offset, slot.object_path.as_str()))
                .or_default()
                .push((AttachKey::of(slot), slot));
        }
        let mut assigned = BTreeMap::new();
        let mut claimed_positions = BTreeSet::new();
        for (old_key, position) in &self.slot_by_key {
            if rebuilt.slot_by_key.contains_key(old_key) || claimed_positions.contains(position) {
                continue;
            }
            let Some(old_slot) = self.slots.get(*position) else {
                continue;
            };
            let Some(candidates) =
                index.get(&(old_slot.file_offset, old_slot.object_path.as_str()))
            else {
                continue;
            };
            for (new_key, new_slot) in candidates {
                if assigned.contains_key(new_key) {
                    continue;
                }
                if !migration_matches(
                    old_slot,
                    self.object_identities.get(&old_slot.object),
                    new_slot,
                    rebuilt.object_identities.get(&new_slot.object),
                ) {
                    continue;
                }
                // A migration that would newly merge the owners to ambiguous
                // would lower a linked semantic cell without replacing its
                // kernel cookie. Refuse it: the old cell retires and the
                // returning target takes a fresh semantic index or an honest
                // counted refusal instead.
                if self.reuse_makes_new_ambiguity(*position, rebuilt, new_slot) {
                    continue;
                }
                assigned.insert(*new_key, *position);
                claimed_positions.insert(*position);
                break;
            }
        }
        assigned
    }

    /// Bounds capture-lifetime metadata to the cells the plan still holds:
    /// only live and retired slots (and live modules) keep ordinals,
    /// unnamed reasons and object identities. A reclaimed position
    /// transfers the old key's ordinals and reasons to the returning key
    /// first, so no history is lost.
    fn prune_capture_memory(&mut self) {
        let live_keys: BTreeSet<AttachKey> = self.slots.iter().map(AttachKey::of).collect();
        self.slot_ordinals.retain(|key, _| live_keys.contains(key));
        self.slot_unnamed_reasons
            .retain(|key, _| live_keys.contains(key));
        let live_objects: BTreeSet<PinnedObjectId> = self
            .slots
            .iter()
            .map(|slot| slot.object)
            .chain(self.modules.iter().map(|module| module.object))
            .collect();
        self.object_identities
            .retain(|object, _| live_objects.contains(object));
    }

    /// The slot index for one exact attach target, if this plan holds it
    /// (packet 6.13: the pre-arm arm check maps declared keys to session
    /// links and their stamps).
    pub(crate) fn slot_index_for_key(&self, key: AttachKey) -> Option<u32> {
        self.slot_by_key
            .get(&key)
            .and_then(|position| u32::try_from(*position).ok())
    }

    /// How many allocated slots are still active right now (U-14): the plan's
    /// current active set, not a churn count. It reaches 0 for a scan-only
    /// `--pid` capture once its target has exited (every key an unpinned
    /// object loses retires together), and shrinks independently whenever a
    /// live attach or replacement fails or a process generation is lost.
    /// `self.slots.len() - active_slot_count()` therefore mixes several
    /// causes and must not be read as a restart/replacement count.
    pub fn active_slot_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| self.is_active(slot.index))
            .count()
    }

    /// The capture-lifetime aggregate owner, including an inactive slot, or
    /// `None` when no single module can own that cell's counts.
    pub fn module_of_slot(&self, slot: u32) -> Option<ModuleId> {
        match self.aggregate_owners.get(slot as usize) {
            Some(AggregateOwner::Sole(module)) => Some(*module),
            Some(AggregateOwner::Unowned | AggregateOwner::Ambiguous) | None => None,
        }
    }

    /// The sole owner in the current attachment topology. Inactive slots and
    /// currently shared targets have no active owner.
    pub fn active_module_of_slot(&self, slot: u32) -> Option<ModuleId> {
        if !self.is_active(slot) {
            return None;
        }
        self.slots
            .get(slot as usize)
            .filter(|slot| slot.module_ids.len() == 1)
            .map(|slot| slot.module_ids[0])
    }

    pub(crate) fn slot_is_module_ambiguous(&self, slot: u32) -> bool {
        matches!(
            self.aggregate_owners.get(slot as usize),
            Some(AggregateOwner::Ambiguous)
        )
    }

    pub(crate) fn refused_modules(&self) -> impl Iterator<Item = (PinnedObjectId, &Skipped)> {
        self.refused_module_objects
            .iter()
            .map(|(object, skipped, _)| (*object, skipped))
    }

    /// The refused records with their merge-time kinds, in `refused_modules`
    /// order. Engine pause and history decisions read the kind; the reason
    /// is display text only.
    pub(crate) fn refused_modules_typed(
        &self,
    ) -> impl Iterator<Item = (PinnedObjectId, &Skipped, RefusalKind)> {
        self.refused_module_objects
            .iter()
            .map(|(object, skipped, kind)| (*object, skipped, *kind))
    }

    /// Whether `object`'s gap is an awaiting-publication closure gap: a
    /// Detailed closure limited to its published tables with none yet. Keyed
    /// on the merge-time kind and the exact object, never on reason wording
    /// or subject paths.
    pub(crate) fn object_awaits_publication(&self, object: PinnedObjectId) -> bool {
        self.refused_module_objects
            .iter()
            .any(|(o, _, kind)| *o == object && *kind == RefusalKind::AwaitingPublication)
    }

    /// Every active exact target, under the object of each module that
    /// currently owns it. A module found here is already admitted: when its
    /// growth does not fit, it keeps these endpoints (G-03).
    fn active_keys_by_owner(&self) -> BTreeMap<PinnedObjectId, BTreeSet<AttachKey>> {
        let objects: BTreeMap<ModuleId, PinnedObjectId> = self
            .modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect();
        let mut owned: BTreeMap<PinnedObjectId, BTreeSet<AttachKey>> = BTreeMap::new();
        for (key, position) in &self.slot_by_key {
            let Some(slot) = self.slots.get(*position) else {
                continue;
            };
            for module in &slot.module_ids {
                if let Some(object) = objects.get(module) {
                    owned.entry(*object).or_default().insert(*key);
                }
            }
        }
        owned
    }

    pub(crate) fn effective_semantics(&self, slot: &Slot) -> SlotSemantics {
        if self.slot_is_module_ambiguous(slot.index) {
            SlotSemantics::COUNT_ONLY
        } else {
            slot.semantics
        }
    }

    /// Renames this snapshot's providers, aggregate cells included. Slot
    /// ownership and the aggregate-cell owners name the same modules, so they
    /// are renamed together: leaving the cells on the pre-rename IDs makes the
    /// next [`Self::extend_exact_with_stable_module_ids`] read one provider
    /// under two IDs as two rivals and latch a false `module_ambiguous` on
    /// every one of its cells.
    pub(crate) fn rebind_module_ids(
        &mut self,
        slots: Vec<Slot>,
        remap: &BTreeMap<ModuleId, ModuleId>,
    ) {
        self.mutations.bump();
        for owner in &mut self.aggregate_owners {
            if let AggregateOwner::Sole(id) = owner
                && let Some(stable) = remap.get(id)
            {
                *owner = AggregateOwner::Sole(*stable);
            }
        }
        self.slots = slots;
    }

    /// Retains only the aggregate-cell provenance a fully reconciled candidate
    /// proved about already-active exact targets. Candidate identities and
    /// topology remain local until their transaction commits.
    pub(crate) fn latch_ambiguity_from(&mut self, candidate: &Self) -> bool {
        self.mutations.bump();
        let mut changed = false;
        for (key, candidate_position) in &candidate.slot_by_key {
            if candidate.aggregate_owners.get(*candidate_position)
                != Some(&AggregateOwner::Ambiguous)
            {
                continue;
            }
            if let Some(current_position) = self.slot_by_key.get(key) {
                let owner = &mut self.aggregate_owners[*current_position];
                changed |= *owner != AggregateOwner::Ambiguous;
                *owner = AggregateOwner::Ambiguous;
            }
        }
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
        changed
    }

    /// Applies a complete fresh planner snapshot without changing already
    /// allocated slot IDs. Only a semantic downgrade to descriptor zero may
    /// replace an existing exact target; descriptors are frozen before any
    /// attachment and can never be upgraded or otherwise mutated live.
    pub fn extend_exact(&mut self, mut rebuilt: AttachPlan) -> Result<AttachDelta, String> {
        self.mutations.bump();
        self.validate_slot_index()?;
        rebuilt.validate_slot_index()?;
        self.validate_matching_policy(&rebuilt)?;
        self.remap_modules(&mut rebuilt)?;
        self.extend_exact_prepared(rebuilt)
    }

    /// Applies an Engine-bound snapshot whose stable module IDs were already
    /// resolved from exact capture-lifetime identity. Unlike [`Self::extend_exact`]
    /// it does not re-donate a retired module's ID: the engine's stable ID is
    /// the capture-lifetime identity, and two live identities for one target
    /// are two real owners (a shared cell). A reclaim that would merge them
    /// prefers a fresh semantic index while the budget allows it, and only at
    /// capacity lowers the cell to count-only and reports the ambiguity;
    /// neither path leaves a linked cell silently downgraded.
    pub(crate) fn extend_exact_with_stable_module_ids(
        &mut self,
        rebuilt: AttachPlan,
    ) -> Result<AttachDelta, String> {
        self.mutations.bump();
        self.validate_slot_index()?;
        rebuilt.validate_slot_index()?;
        self.validate_matching_policy(&rebuilt)?;
        Self::validate_stable_module_ids(&rebuilt)?;
        self.extend_exact_prepared(rebuilt)
    }

    fn extend_exact_prepared(&mut self, rebuilt: AttachPlan) -> Result<AttachDelta, String> {
        self.mutations.bump();
        self.validate_slot_index()?;
        rebuilt.validate_slot_index()?;
        let mut rebuilt = rebuilt;
        if let Err(error) = self.validate_extension_capacity(&rebuilt) {
            // Growth omission at true capacity: shed overflowing demand one
            // object at a time — a module with nothing to keep is refused
            // whole, an object that keeps cells keeps them and omits only
            // its fresh cells as a counted growth gap — instead of aborting
            // the capture. Retirement, replacement and every kept/active
            // cell stay. Other policies keep the original error with no
            // repair attempted.
            if !rebuilt.repair_overflowing_extension(self) {
                return Err(error);
            }
            self.validate_extension_capacity(&rebuilt)?;
            debug_assert!(
                rebuilt.validate_slot_index().is_ok(),
                "the fallback repair keeps a clean slot index"
            );
        }

        // Exact reuse assignments, computed once and applied verbatim so
        // merge accounting, capacity validation and allocation agree:
        // migration onto a still-active index first, then the merge's
        // reclaim tickets onto retired indices (one key per position).
        let (migrated, reclaimed, _) = self.reuse_assignments(&rebuilt);
        let mut migrated_by_position: BTreeMap<usize, (AttachKey, usize)> = BTreeMap::new();
        for (new_key, position) in &migrated {
            if let Some(new_index) = rebuilt.slot_by_key.get(new_key) {
                migrated_by_position.insert(*position, (*new_key, *new_index));
            }
        }
        // Old retired keys by position, built once: consuming a reclaimed
        // position never scans the retirement memory per slot.
        let mut retired_by_position: BTreeMap<usize, Vec<AttachKey>> = BTreeMap::new();
        for (old_key, remembered) in &self.retired_keys {
            for position in remembered.iter() {
                retired_by_position
                    .entry(position)
                    .or_default()
                    .push(*old_key);
            }
        }

        let mut slots = self.slots.clone();
        let mut slot_by_key = self.slot_by_key.clone();
        let mut retired_slots = self.retired_slots.clone();
        let mut retired_keys = self.retired_keys.clone();
        let mut revivable = self.revivable.clone();
        let mut aggregate_owners = self.aggregate_owners.clone();
        for (owner, slot) in aggregate_owners.iter_mut().zip(&self.slots) {
            *owner = owner.merge(AggregateOwner::from_module_ids(&slot.module_ids));
        }
        let mut delta = AttachDelta {
            new: vec![],
            replace: vec![],
            retire: vec![],
        };
        // Exact targets whose verified basis carried across an unfinished
        // re-proof instead of replacing (see the carry branch below).
        let mut carried_keys = BTreeSet::new();
        // Semantic endpoints lowered onto reoccupied count-only cells for
        // capacity, by owning object, for the lowering records below.
        let mut lowered: BTreeMap<PinnedObjectId, usize> = BTreeMap::new();

        for (key, position) in &self.slot_by_key {
            if rebuilt.slot_by_key.contains_key(key) {
                continue;
            }
            // Pin migration (coverage): a same-file new pin (same offset,
            // path, names, descriptor and positive file identity on both
            // sides) reuses the still-active index in place with no
            // retire/new delta, so file-based links stay attached and
            // counts continue with no blind gap. The assignment is exact
            // and one-to-one; every mismatch fails closed to retire+admit.
            if let Some((new_key, new_index)) = migrated_by_position.get(position).copied() {
                let new_slot = &rebuilt.slots[new_index];
                let mut updated = new_slot.clone();
                updated.index = *position as u32;
                let previous = aggregate_owners[*position];
                let candidate = if rebuilt.slot_is_module_ambiguous(new_slot.index) {
                    AggregateOwner::Ambiguous
                } else {
                    AggregateOwner::from_module_ids(&updated.module_ids)
                };
                let merged = previous.reclaim(candidate);
                aggregate_owners[*position] = merged;
                if merged == AggregateOwner::Ambiguous && updated.descriptor_index != 0 {
                    // The gate in `migration_assignment` rejects a migration
                    // that would newly make the owners ambiguous, so this
                    // branch is defensive: it should only be reachable for
                    // an already ambiguous cell. If such a cell ever still
                    // carries a descriptor, replace the link rather than
                    // downgrade the plan silently.
                    updated.descriptor_index = 0;
                    updated.semantics = SlotSemantics::COUNT_ONLY;
                    updated.semantic_ambiguous = true;
                    delta.replace.push(updated.clone());
                }
                if let Some(ordinals) = self.slot_ordinals.remove(key) {
                    self.slot_ordinals
                        .entry(new_key)
                        .or_default()
                        .extend(ordinals);
                }
                // The superseded key's reasons follow the migrated key
                // like its ordinals, so the union below keeps what the
                // old pin's row proved, not just the returning claim.
                // A retired same-key row keeps rendering under the old
                // key, so the entry is copied while any other slot
                // under it remains; only a fully vacated key moves its
                // entry. The end-of-surgery retain drops whatever no
                // remaining row reads.
                let keep_old_key = self
                    .slots
                    .iter()
                    .enumerate()
                    .any(|(index, slot)| index != *position && AttachKey::of(slot) == *key);
                let carried = if keep_old_key {
                    self.slot_unnamed_reasons.get(key).cloned()
                } else {
                    self.slot_unnamed_reasons.remove(key)
                };
                if let Some(reasons) = carried {
                    self.slot_unnamed_reasons
                        .entry(new_key)
                        .or_default()
                        .extend(reasons);
                }
                slots[*position] = updated;
                slot_by_key.remove(key);
                slot_by_key.insert(new_key, *position);
                retired_keys.remove(&new_key);
                revivable.remove(&new_key);
                continue;
            }
            retired_slots.insert(*position);
            let retired_semantic = slots[*position].descriptor_index != 0;
            remember_retired(&mut retired_keys, *key, *position, retired_semantic);
            slot_by_key.remove(key);
            delta.retire.push(slots[*position].clone());
        }

        for slot in &rebuilt.slots {
            if !rebuilt.is_active(slot.index) {
                continue;
            }
            let key = AttachKey::of(slot);
            // Pin-migrated new keys (same-file new pin IDs updated in place
            // in the retire loop above, no delta) read back here like kept
            // keys, so they stay active with no fresh slots and no gap.
            if let Some(position) = slot_by_key.get(&key).copied() {
                let old = slots[position].clone();
                let mut updated = slot.clone();
                updated.index = old.index;
                let previous_owner = aggregate_owners[position];
                let candidate_owner = if rebuilt.slot_is_module_ambiguous(slot.index) {
                    AggregateOwner::Ambiguous
                } else {
                    AggregateOwner::from_module_ids(&updated.module_ids)
                };
                aggregate_owners[position] = previous_owner.merge(candidate_owner);
                if previous_owner != AggregateOwner::Ambiguous
                    && aggregate_owners[position] == AggregateOwner::Ambiguous
                    && updated.descriptor_index != 0
                {
                    updated.descriptor_index = 0;
                    updated.semantics = SlotSemantics::COUNT_ONLY;
                    updated.semantic_ambiguous = true;
                }
                if aggregate_owners[position] == AggregateOwner::Ambiguous {
                    updated.names.extend(old.names.iter().cloned());
                    updated.names.sort();
                    updated.names.dedup();
                    drop_transparent_unknown(&mut updated.names);
                    updated.aliased |= old.aliased || updated.names.len() >= 2;
                    if old.descriptor_index == 0 || updated.descriptor_index == 0 {
                        updated.semantic_ambiguous = true;
                    }
                } else if updated.names == [UNKNOWN_FUNCTION_NAME] {
                    // A rebuild that learned nothing new about names must not
                    // clobber the last authorized name (an export-derived
                    // provisional seed, an earlier linkage) with `unknown`.
                    updated.names.clone_from(&old.names);
                    updated.aliased = old.aliased;
                }
                if old.descriptor_index != updated.descriptor_index {
                    if old.descriptor_index == 0 {
                        updated.descriptor_index = 0;
                        updated.semantics = SlotSemantics::COUNT_ONLY;
                    } else if updated.descriptor_index != 0 && old.semantics == updated.semantics {
                        updated.descriptor_index = old.descriptor_index;
                    } else {
                        if updated.descriptor_index != 0 {
                            return Err(format!(
                                "slot {} descriptor cannot change from {} to {} after policy freeze",
                                old.index, old.descriptor_index, updated.descriptor_index
                            ));
                        }
                        // Carry across an unfinished re-proof: the same
                        // verified table (same exact target, owners
                        // agreeing, rebuilt names reproduced verbatim,
                        // rebuilt slot unshared) re-proved its layout
                        // except for scan finished-ness — typically
                        // restored tables on a metadata-only loader scan.
                        // The names compared are the rebuilt slot's own,
                        // before the merge restores old names over an
                        // `unknown`: a rename the new evidence cannot
                        // authorize must not inherit old descriptors. The
                        // old descriptors stay; anything else (forged
                        // entries, static rivals, renames, ambiguity,
                        // first sight) still replaces into count-only
                        // below.
                        let carry_verified = self.standard_layout_slots.contains(&old.index)
                            && rebuilt.reproven_unfinished_slots.contains(&slot.index)
                            && aggregate_owners[position] != AggregateOwner::Ambiguous
                            && slot.names == old.names
                            && slot.module_ids.len() < 2;
                        // A count-only slot that only a manifest still
                        // claims, under the same name, after the scanned
                        // table that also held it retired (a getter-only
                        // manifest's getter slot outliving its program's
                        // scanned table) keeps its live descriptor: both
                        // descriptors decode nothing, so a replacement
                        // would detach the probe for nothing. The kept
                        // descriptor keeps its authorization: a descriptor
                        // without its owner is invalid, and the rebuilt
                        // manifest names the same sole owner. A rescan that
                        // still contributes (a forged or rival table)
                        // replaces as before.
                        let sources = |plan: &AttachPlan, ids: &[ModuleId]| -> Vec<&'static str> {
                            ids.iter()
                                .filter_map(|id| plan.modules.iter().find(|m| m.id == *id))
                                .map(|module| module.source)
                                .collect()
                        };
                        let scan_retired = sources(self, &old.module_ids)
                            .iter()
                            .any(|source| source.contains("scan"))
                            && {
                                let rebuilt_sources = sources(&rebuilt, &slot.module_ids);
                                !rebuilt_sources.is_empty()
                                    && rebuilt_sources.iter().all(|source| *source == "manifest")
                            };
                        let count_only_same = scan_retired
                            && old.semantics == SlotSemantics::COUNT_ONLY
                            && updated.semantics == SlotSemantics::COUNT_ONLY
                            && aggregate_owners[position] != AggregateOwner::Ambiguous
                            && slot.names == old.names;
                        if count_only_same {
                            updated.descriptor_index = old.descriptor_index;
                            updated.semantic_authorized = old.semantic_authorized;
                            updated.semantic_ambiguous = old.semantic_ambiguous;
                        } else if carry_verified {
                            updated.descriptor_index = old.descriptor_index;
                            updated.semantics = old.semantics;
                            updated.semantic_authorized = old.semantic_authorized;
                            updated.semantic_ambiguous |= old.semantic_ambiguous;
                            updated.aliased |= old.aliased;
                            carried_keys.insert(key);
                        } else {
                            delta.replace.push(updated.clone());
                        }
                    }
                }
                slots[position] = updated;
            } else if let Some(position) = reclaimed.get(&key).copied() {
                // Merge's revisit ticket: the key is eligible for this
                // retired index under the shared predicate (same target, or
                // a new pin of the same file with a positive identity
                // match), so it reoccupies the old index instead of burning
                // a fresh one. Counts continue in place — revive zeroes
                // nothing. A reclaim that would make a semantic cell
                // ambiguous downgrades it to count-only and reports the
                // ambiguity rather than refusing the slot.
                let mut updated = slot.clone();
                updated.index = position as u32;
                let old_slot = slots[position].clone();
                // A semantic return reoccupying a count-only retired cell
                // only ever reaches this branch at capacity (with room it
                // takes a fresh index instead): count it for the capacity
                // lowering record below.
                if old_slot.descriptor_index == 0 && slot.descriptor_index != 0 {
                    *lowered.entry(slot.object).or_default() += 1;
                }
                // A return onto a count-only retired cell reoccupies it as
                // count-only, the way the kept path keeps a count-only
                // cell's descriptor at zero: the retired cell never regains
                // a descriptor through reclaim. A semantic return only
                // arrives here at capacity (see above); with room it takes
                // a fresh semantic index instead.
                if old_slot.descriptor_index == 0 {
                    updated.descriptor_index = 0;
                    updated.semantics = SlotSemantics::COUNT_ONLY;
                    updated.semantic_authorized = false;
                }
                // A same-key count-only return may carry no names (or only a
                // subset of the retired cell's names). Reoccupy the index the
                // same way the kept path treats `unknown`: keep the old
                // authorized names, stay count-only, and never inherit the
                // retired cell's descriptor (the new link carries none). A
                // retired cell that itself carries no known name has nothing
                // to restore: keep its transparent `unknown` rather than
                // strip the last name and leave the display label empty.
                if slot.descriptor_index == 0
                    && !slot.semantic_authorized
                    && old_slot
                        .names
                        .iter()
                        .any(|name| name != UNKNOWN_FUNCTION_NAME)
                    && slot
                        .names
                        .iter()
                        .all(|name| name == UNKNOWN_FUNCTION_NAME || old_slot.names.contains(name))
                {
                    updated.names.extend(old_slot.names.iter().cloned());
                    updated.names.retain(|name| name != UNKNOWN_FUNCTION_NAME);
                    updated.names.sort();
                    updated.names.dedup();
                    updated.aliased = old_slot.aliased || updated.names.len() >= 2;
                    updated.descriptor_index = 0;
                    updated.semantics = SlotSemantics::COUNT_ONLY;
                    updated.semantic_authorized = false;
                }
                let previous_owner = aggregate_owners[position];
                let candidate_owner = if rebuilt.slot_is_module_ambiguous(slot.index) {
                    AggregateOwner::Ambiguous
                } else {
                    AggregateOwner::from_module_ids(&updated.module_ids)
                };
                let merged_owner = previous_owner.reclaim(candidate_owner);
                aggregate_owners[position] = merged_owner;
                // Like the kept path, a reclaim that merges ambiguous is
                // marked even when it reoccupies count-only.
                if merged_owner == AggregateOwner::Ambiguous {
                    if updated.descriptor_index != 0 {
                        updated.descriptor_index = 0;
                        updated.semantics = SlotSemantics::COUNT_ONLY;
                        updated.semantic_authorized = false;
                    }
                    updated.semantic_ambiguous = true;
                }
                // The same function of the same file: its capture-lifetime
                // ordinals follow the returning key.
                let old_key = AttachKey::of(&slots[position]);
                if let Some(ordinals) = self.slot_ordinals.remove(&old_key) {
                    self.slot_ordinals.entry(key).or_default().extend(ordinals);
                }
                // A reclaim onto a retired unknown row merges its
                // reasons into the returning key, never replaces them.
                // A retired sibling keeps rendering under the old key,
                // so the entry is copied while any other slot under it
                // remains; only a fully vacated key moves its entry.
                // The end-of-surgery retain drops whatever no remaining
                // row reads.
                let keep_old_key = slots
                    .iter()
                    .enumerate()
                    .any(|(index, slot)| index != position && AttachKey::of(slot) == old_key);
                let carried = if keep_old_key {
                    self.slot_unnamed_reasons.get(&old_key).cloned()
                } else {
                    self.slot_unnamed_reasons.remove(&old_key)
                };
                if let Some(reasons) = carried {
                    self.slot_unnamed_reasons
                        .entry(key)
                        .or_default()
                        .extend(reasons);
                }
                slots[position] = updated.clone();
                slot_by_key.insert(key, position);
                retired_slots.remove(&position);
                // Reclaim consumes the remembered generations at this
                // position — every old retired key naming it (cross-ID: the
                // same position under a different pin ID) and the returning
                // key itself. Generations any of them still holds elsewhere
                // stay for a later exact-shape return.
                for old_key in retired_by_position
                    .get(&position)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
                {
                    forget_memory_at(&mut retired_keys, old_key, position);
                    forget_memory_at(&mut revivable, old_key, position);
                }
                forget_memory_at(&mut retired_keys, &key, position);
                forget_memory_at(&mut revivable, &key, position);
                delta.new.push(updated);
            } else {
                let mut added = slot.clone();
                added.index = slots.len() as u32;
                let owner = if rebuilt.slot_is_module_ambiguous(slot.index) {
                    AggregateOwner::Ambiguous
                } else {
                    AggregateOwner::from_module_ids(&added.module_ids)
                };
                // A fresh index over an unticketed key drops that key's
                // revival memory: the return matched no retired generation.
                // A ticketed key that takes a fresh index instead (a reverse
                // flip with room) keeps its retired generation: the next
                // same-shape return still reoccupies it, which is what caps
                // flip-flopping keys at two generations.
                if !rebuilt.reclaimed.contains_key(&key) {
                    retired_keys.remove(&key);
                    revivable.remove(&key);
                }
                slot_by_key.insert(key, slots.len());
                delta.new.push(added.clone());
                slots.push(added);
                aggregate_owners.push(owner);
            }
        }

        // One counted capacity-lowering record per lowered object: the
        // module attached, but its semantic endpoints were lowered onto
        // reoccupied count-only cells for capacity. Built before the
        // rebuilt plan's fields move below.
        let lowering_records: Vec<(PinnedObjectId, Skipped)> = lowered
            .iter()
            .map(|(object, count)| {
                let subject = rebuilt
                    .modules
                    .iter()
                    .find(|module| module.object == *object)
                    .map(|module| module.path.clone())
                    .unwrap_or_else(|| format!("object {object:?}"));
                let in_use = slots.len();
                let retired = retired_slots.len();
                let reason = capacity_lowering_reason(
                    *count,
                    self.admission_policy,
                    in_use,
                    in_use.saturating_sub(retired),
                    retired,
                );
                (*object, Skipped { subject, reason })
            })
            .collect();

        self.slots = slots;
        // Standard-layout basis follows the exact target across the
        // remap: rebuilt keys take the rebuilt basis, retired keys keep
        // the basis their historical cells were recorded under, and
        // carried keys keep the verified basis the carry branch preserved
        // their descriptors under.
        let merged_standard: BTreeSet<u32> = self
            .slots
            .iter()
            .filter(|slot| slot.semantic_authorized)
            .filter(|slot| {
                let key = AttachKey::of(slot);
                match rebuilt.slot_by_key.get(&key) {
                    Some(position) => {
                        rebuilt.standard_layout_slots.contains(&(*position as u32))
                            || (carried_keys.contains(&key)
                                && self.standard_layout_slots.contains(&slot.index))
                    }
                    None => self.standard_layout_slots.contains(&slot.index),
                }
            })
            .map(|slot| slot.index)
            .collect();
        self.standard_layout_slots = merged_standard;
        // Re-proof permission reflects the freshest lowering only: rebuilt
        // keys take the rebuilt permission, and superseded history —
        // including permissions this merge already consumed by carrying —
        // lapses rather than lingering.
        let merged_reproven: BTreeSet<u32> = self
            .slots
            .iter()
            .filter(|slot| {
                rebuilt
                    .slot_by_key
                    .get(&AttachKey::of(slot))
                    .is_some_and(|position| {
                        rebuilt
                            .reproven_unfinished_slots
                            .contains(&(*position as u32))
                    })
            })
            .map(|slot| slot.index)
            .collect();
        self.reproven_unfinished_slots = merged_reproven;
        self.standard_layout_evidence
            .extend(rebuilt.standard_layout_evidence.iter().copied());
        // Capture-lifetime disclosure: ordinals and identities follow the
        // live cells (a reclaim or migration transfers the old key's
        // ordinals first) and are then bounded to the live and retired
        // slots, so pin churn cannot grow them without bound.
        for (key, ordinals) in rebuilt.slot_ordinals {
            self.slot_ordinals.entry(key).or_default().extend(ordinals);
        }
        // Unnamed reasons follow the final names, not the maps: a slot the
        // surgery left unknown unions the superseded and rebuilt reasons
        // (both proved the key unproven), while a slot the surgery named
        // drops its reasons with `unknown`.
        let mut merged_reasons = std::mem::take(&mut self.slot_unnamed_reasons);
        for (key, reasons) in rebuilt.slot_unnamed_reasons {
            merged_reasons.entry(key).or_default().extend(reasons);
        }
        self.slot_unnamed_reasons = merged_reasons;
        self.retain_readable_unnamed_reasons();
        self.object_identities.extend(rebuilt.object_identities);
        self.modules = rebuilt.modules;
        // The spill count is current-state evidence like `entries_seen`,
        // not a high-water mark (capture history keeps those separately):
        // a live merge that bypasses a spilled table resolves the spill.
        self.uncorroborated_candidates = rebuilt.uncorroborated_candidates;
        self.skipped = rebuilt.skipped;
        self.modules_skipped = rebuilt.modules_skipped;
        self.refused_module_objects = rebuilt.refused_module_objects;
        for (object, record) in lowering_records {
            self.refused_module_objects.push((
                object,
                record.clone(),
                RefusalKind::CapacityLowering,
            ));
            self.modules_skipped.push(record);
        }
        self.entries_seen = rebuilt.entries_seen;
        self.surfaces = rebuilt.surfaces;
        self.vendor_interfaces = rebuilt.vendor_interfaces;
        self.interface_list = rebuilt.interface_list;
        self.slot_by_key = slot_by_key;
        self.provisional_get_function_list = rebuilt.provisional_get_function_list;
        self.retired_slots = retired_slots;
        self.retired_keys = retired_keys;
        self.revivable = revivable;
        self.aggregate_owners = aggregate_owners;
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
        self.reclaimed.clear();
        self.prune_capture_memory();
        Ok(delta)
    }

    fn validate_stable_module_ids(rebuilt: &AttachPlan) -> Result<(), String> {
        let mut ids = BTreeSet::new();
        let mut objects = BTreeSet::new();
        for module in &rebuilt.modules {
            if !ids.insert(module.id) {
                return Err(format!("duplicate rebuilt module id {}", module.id.0));
            }
            if !objects.insert(module.object) {
                return Err(format!("duplicate module object {:?}", module.object));
            }
        }
        for slot in &rebuilt.slots {
            if !rebuilt.is_active(slot.index) {
                continue;
            }
            for module in &slot.module_ids {
                if !ids.contains(module) {
                    return Err(format!(
                        "slot {} references missing rebuilt module {}",
                        slot.index, module.0
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_extension_capacity(&self, rebuilt: &AttachPlan) -> Result<(), String> {
        // Additions need a new index except where the exact reuse assignment
        // extend applies reoccupies a live or retired index. Both sides read
        // the same computation, so validation counts exactly what allocation
        // allocates.
        let (_, _, additions) = self.reuse_assignments(rebuilt);
        self.admission_policy
            .checked_required(self.slots.len(), additions)
            .map(|_| ())
            .map_err(|error| format!("{error}; refusing to attach a prefix"))
    }

    fn validate_matching_policy(&self, rebuilt: &AttachPlan) -> Result<(), String> {
        if self.admission_policy != rebuilt.admission_policy {
            return Err("rebuilt attach plan admission policy changed during capture".into());
        }
        Ok(())
    }

    /// The one infallible cleanup for a candidate that lost a process
    /// generation after its links were already mutated. Every endpoint whose
    /// exact pinned identity left with that generation stops accepting probes,
    /// and its module and capacity refusal go with it. An endpoint whose
    /// target is still pinned but whose every owning module left loses its
    /// vanished owners; with no owner left it retires like an unpinned one,
    /// and with survivors it stays attached under them. Allocated slot IDs are
    /// never given back. A cell this candidate allocated itself — index at or
    /// past `accepted_slots` — was never accepted by anybody, so it may not
    /// keep a sole provider owner; an already-accepted owner and latched
    /// ambiguity both stay. Returns the endpoints the caller must detach.
    pub(crate) fn retire_unpinned_targets(
        &mut self,
        pinned: &PinnedObjects,
        accepted_slots: usize,
    ) -> Vec<Slot> {
        self.mutations.bump();
        self.modules
            .retain(|module| pinned.summary(module.object).is_some());
        self.refused_module_objects
            .retain(|(object, _, _)| pinned.summary(*object).is_some());
        let surviving: BTreeSet<ModuleId> = self.modules.iter().map(|module| module.id).collect();
        let mut orphaned: Vec<Slot> = Vec::new();
        for (position, slot) in self.slots.iter_mut().enumerate() {
            if self.retired_slots.contains(&position) {
                continue;
            }
            if pinned.summary(slot.object).is_none() {
                continue;
            }
            if slot.module_ids.iter().all(|id| surviving.contains(id)) {
                continue;
            }
            slot.module_ids.retain(|id| surviving.contains(id));
            if slot.module_ids.is_empty() {
                orphaned.push(slot.clone());
            }
        }
        let mut retired: Vec<Slot> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(position, slot)| {
                !self.retired_slots.contains(position) && pinned.summary(slot.object).is_none()
            })
            .map(|(_, slot)| slot.clone())
            .collect();
        retired.extend(orphaned);
        for slot in &retired {
            self.deactivate(slot.index);
            let position = slot.index as usize;
            if position >= accepted_slots
                && matches!(self.aggregate_owners[position], AggregateOwner::Sole(_))
            {
                self.aggregate_owners[position] = AggregateOwner::Unowned;
            }
        }
        retired
    }

    /// A failed replacement must not revive the old descriptor or reuse its
    /// cookie. It remains a visible, inactive aggregate slot with finite
    /// attachment evidence owned by the caller.
    pub(crate) fn deactivate(&mut self, slot: u32) {
        self.mutations.bump();
        let position = slot as usize;
        if position >= self.slots.len() {
            return;
        }
        let key = AttachKey::of(&self.slots[position]);
        self.provisional_get_function_list.remove(&key);
        if !self.is_active(slot) {
            return;
        }
        self.retired_slots.insert(position);
        let retired_semantic = self.slots[position].descriptor_index != 0;
        remember_retired(&mut self.retired_keys, key, position, retired_semantic);
        self.slot_by_key.remove(&key);
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
    }

    /// Forgets one retired position: a descriptor-replaced slot must
    /// never revive its old descriptor or reuse its cookie, so a failed
    /// replacement leaves no revival memory behind at its index. The
    /// key's generations elsewhere stay: only this position was
    /// replaced.
    pub(crate) fn forget_retired_key(&mut self, slot: u32) {
        self.mutations.bump();
        let position = slot as usize;
        if position >= self.slots.len() {
            return;
        }
        let key = AttachKey::of(&self.slots[position]);
        forget_memory_at(&mut self.retired_keys, &key, position);
        forget_memory_at(&mut self.revivable, &key, position);
    }

    /// Gives back the cells at `accepted..` — every cell this candidate
    /// allocated past the accepted plan — when none of them was ever linked
    /// (PC-1). "Allocated slot IDs are never given back" protects a cell that
    /// a link may have counted into; a candidate whose attach never ran has
    /// no such cell, and keeping them burned the lifetime budget whenever the
    /// same listed-but-inactive endpoints were planned again with additions
    /// closed. Only a wholly inactive tail is withdrawn: an active cell means
    /// a link exists, and then nothing is given back. Counter staging also
    /// consumes positions before links/publication: its history is retained
    /// even when clean rollback left those cells inactive and never published.
    pub(crate) fn withdraw_unlinked_additions(&mut self, accepted: usize) {
        self.mutations.bump();
        let accepted = accepted.max(self.counter_consumed_end as usize);
        if self.slots.len() <= accepted
            || (accepted..self.slots.len()).any(|position| self.is_active(position as u32))
        {
            return;
        }
        self.slots.truncate(accepted);
        self.aggregate_owners.truncate(accepted);
        self.standard_layout_slots
            .retain(|position| (*position as usize) < accepted);
        self.reproven_unfinished_slots
            .retain(|position| (*position as usize) < accepted);
        self.retired_slots.retain(|position| *position < accepted);
        for memory in [&mut self.retired_keys, &mut self.revivable] {
            retain_memory(memory, |position| (position < accepted).then_some(position));
        }
        self.slot_by_key.retain(|_, position| *position < accepted);
        let slot_by_key = &self.slot_by_key;
        self.provisional_get_function_list
            .retain(|key, _| slot_by_key.contains_key(key));
        // Given-back cells take their reason entries with them.
        self.retain_readable_unnamed_reasons();
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
        self.prune_capture_memory();
    }

    /// Excises never-linked tail cells this candidate allocated past
    /// `accepted` — the partial-withhold companion to
    /// [`withdraw_unlinked_additions`](Self::withdraw_unlinked_additions),
    /// which only takes back a wholly inactive tail. A withheld retry's
    /// cell was allocated by this candidate and deactivated before any
    /// link, so giving it back cannot strand a count; keeping it would
    /// burn the capture-lifetime budget on every deferral tick. Only
    /// cells at `accepted..` that are inactive are removed — active cells
    /// and cells below `accepted` or the consumed counter floor are never
    /// touched. Surviving unconsumed tail cells
    /// shift down with their indices, owners, and key/retirement
    /// positions remapped. Returns the old-index → new-index map
    /// (`u32::MAX` for excised cells) so the caller can remap detached
    /// slot clones (delta entries).
    pub(crate) fn excise_unlinked_tail_cells(
        &mut self,
        accepted: usize,
        cells: &BTreeSet<u32>,
    ) -> Vec<u32> {
        self.mutations.bump();
        let accepted = accepted.max(self.counter_consumed_end as usize);
        let old_len = self.slots.len();
        debug_assert_eq!(self.aggregate_owners.len(), old_len);
        let remove: BTreeSet<usize> = cells
            .iter()
            .map(|cell| *cell as usize)
            .filter(|position| {
                *position >= accepted && *position < old_len && !self.is_active(*position as u32)
            })
            .collect();
        let mut old_to_new = vec![u32::MAX; old_len];
        if remove.is_empty() {
            for (position, new) in old_to_new.iter_mut().enumerate() {
                *new = position as u32;
            }
            return old_to_new;
        }
        let mut slots = Vec::with_capacity(old_len - remove.len());
        for (position, mut slot) in self.slots.drain(..).enumerate() {
            if remove.contains(&position) {
                continue;
            }
            slot.index = slots.len() as u32;
            old_to_new[position] = slot.index;
            slots.push(slot);
        }
        let mut owners = Vec::with_capacity(old_len - remove.len());
        for (position, owner) in self.aggregate_owners.drain(..).enumerate() {
            if !remove.contains(&position) {
                owners.push(owner);
            }
        }
        debug_assert_eq!(slots.len(), owners.len());
        self.slots = slots;
        self.aggregate_owners = owners;
        self.retired_slots = self
            .retired_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new.get(*position).copied().unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new as usize)
            })
            .collect();
        self.standard_layout_slots = self
            .standard_layout_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new
                    .get(*position as usize)
                    .copied()
                    .unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new)
            })
            .collect();
        self.reproven_unfinished_slots = self
            .reproven_unfinished_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new
                    .get(*position as usize)
                    .copied()
                    .unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new)
            })
            .collect();
        for memory in [&mut self.retired_keys, &mut self.revivable] {
            retain_memory(memory, |position| {
                let new = old_to_new.get(position).copied().unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new as usize)
            });
        }
        for position in self.slot_by_key.values_mut() {
            let new = old_to_new.get(*position).copied().unwrap_or(u32::MAX);
            debug_assert!(
                new != u32::MAX,
                "an excised cell must already have left the key index"
            );
            if new != u32::MAX {
                *position = new as usize;
            }
        }
        self.slot_by_key
            .retain(|_, position| *position < self.slots.len());
        let slot_by_key = &self.slot_by_key;
        self.provisional_get_function_list
            .retain(|key, _| slot_by_key.contains_key(key));
        // Excised cells take their reason entries with them.
        self.retain_readable_unnamed_reasons();
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
        self.prune_capture_memory();
        old_to_new
    }

    /// Extension fallback: shed overflowing demand one object at a time, in
    /// reverse admission order, re-validating after each step and stopping
    /// as soon as the extension fits. An object with no kept or reused cell
    /// is refused whole; an object that keeps cells — an existing module's
    /// growth, or a new pin continuing on migrated or reclaimed cells —
    /// keeps its module on those cells and omits only its fresh cells as a
    /// counted growth gap. Retirement, replacement and every kept/active
    /// cell stay. Returns whether the extension fits now; when no module
    /// owns a fresh cell to shed, nothing changes and the caller reports
    /// the original capacity error instead of hiding it.
    fn repair_overflowing_extension(&mut self, prior: &Self) -> bool {
        if !matches!(self.admission_policy, AdmissionPolicy::Detailed(_))
            || !matches!(prior.admission_policy, AdmissionPolicy::Detailed(_))
        {
            return false;
        }
        // Fallback diagnostics, fixed at entry: what merge charged against
        // what the extension needs, so a merge/extend disagreement reads as
        // a diagnosed fallback instead of an ordinary refusal.
        let (_, _, extend_additions) = prior.reuse_assignments(self);
        let merge_additions = self
            .slot_by_key
            .keys()
            .filter(|key| !prior.slot_by_key.contains_key(key) && !self.reclaimed.contains_key(key))
            .count();
        let lifetime = prior.slots.len().saturating_add(extend_additions);
        let marker = format!(
            "; extend fallback fired: merge charged {merge_additions} additions in a {}-slot snapshot; \
             extend needs {extend_additions} additions in {lifetime} of {} lifetime slots",
            self.slots.len(),
            prior.admission_policy.endpoint_limit(),
        );
        let pristine = self.clone();
        if !self.shed_until_fits(prior, &marker, &BTreeSet::new()) {
            return false;
        }
        // Re-admit pass: shedding in reverse admission order can
        // over-refuse (a whole new module goes before an existing
        // module's growth, and then the growth goes too). Once the plan
        // fits, every whole-refused victim gets one chance back,
        // earliest-admitted first: re-run the shed from the pristine
        // snapshot with that victim (and every re-admitted one)
        // protected, and keep the trial only when it fits without
        // refusing anything the current plan admits.
        let mut protected = BTreeSet::new();
        let mut attempted = BTreeSet::new();
        loop {
            let candidates = self.whole_refused_in_admission_order(&pristine);
            let Some(victim) = candidates
                .into_iter()
                .find(|victim| !attempted.contains(victim))
            else {
                break;
            };
            attempted.insert(victim);
            let mut trial_protected = protected.clone();
            trial_protected.insert(victim);
            let mut trial = pristine.clone();
            if trial.shed_until_fits(prior, &marker, &trial_protected)
                && !trial.refusal_worse_than(self)
            {
                *self = trial;
                protected.insert(victim);
            }
        }
        true
    }

    /// Sheds overflow victims until the extension fits or no unprotected
    /// module holds a fresh cell. A protection may legitimately hold the
    /// overflow, so a trial that cannot fit around its protections fails
    /// (returns false) instead of asserting.
    fn shed_until_fits(
        &mut self,
        prior: &Self,
        marker: &str,
        protected: &BTreeSet<PinnedObjectId>,
    ) -> bool {
        loop {
            if prior.validate_extension_capacity(self).is_ok() {
                return true;
            }
            let Some(victim) = prior.overflow_victim(self, protected) else {
                // Only kept and reused demand without a fresh cell to shed
                // still errors, which cannot fit under any repair.
                if protected.is_empty() {
                    let (_, _, additions) = prior.reuse_assignments(self);
                    debug_assert!(
                        additions == 0,
                        "kept+reused alone exceed capacity: {additions} fresh additions with no owning module to shed"
                    );
                }
                return false;
            };
            self.shed_overflow_victim(prior, victim, marker);
        }
    }

    /// Whole-refused victims of the repair, earliest-admitted first by the
    /// pristine snapshot's module order. Merge-refused modules never
    /// entered the snapshot, so they are not re-admit candidates.
    fn whole_refused_in_admission_order(&self, pristine: &Self) -> Vec<PinnedObjectId> {
        let mut order: BTreeMap<PinnedObjectId, (u8, ObjectKey, usize)> = BTreeMap::new();
        for (index, module) in pristine.modules.iter().enumerate() {
            order.entry(module.object).or_insert((
                Self::fallback_class_rank(module.admission_class),
                module.key,
                index,
            ));
        }
        let mut victims: Vec<PinnedObjectId> = self
            .refused_module_objects
            .iter()
            .filter(|(_, _, kind)| *kind == RefusalKind::CapacityWhole)
            .map(|(object, _, _)| *object)
            .filter(|object| order.contains_key(object))
            .collect();
        victims.sort_by(|left, right| order[left].cmp(&order[right]));
        victims
    }

    /// Whether this plan refuses any object worse than `current` does: a
    /// trial re-admission must never displace an already-admitted module.
    /// Kinds rank growth omission below whole refusal; admitted objects
    /// rank lowest. Merge-time kinds are identical on both sides (same
    /// pristine snapshot, and the repair only appends records), so any
    /// consistent rank keeps them equal.
    fn refusal_worse_than(&self, current: &Self) -> bool {
        fn rank(kind: RefusalKind) -> u8 {
            match kind {
                RefusalKind::GrowthOmission => 1,
                RefusalKind::CapacityWhole => 2,
                _ => 3,
            }
        }
        let mut current_ranks: BTreeMap<PinnedObjectId, u8> = BTreeMap::new();
        for (object, _, kind) in &current.refused_module_objects {
            let rank = rank(*kind);
            if current_ranks.get(object).copied().unwrap_or(0) < rank {
                current_ranks.insert(*object, rank);
            }
        }
        self.refused_module_objects
            .iter()
            .any(|(object, _, kind)| rank(*kind) > current_ranks.get(object).copied().unwrap_or(0))
    }

    /// The next fallback victim: the last-admitted unprotected object
    /// holding a fresh cell, by admission class (closures and heuristics
    /// decide last), then object key, then snapshot position. The
    /// within-class demand order merge admits by is not retained on the
    /// plan, so key order breaks those ties; equal demands always order by
    /// key.
    fn overflow_victim(
        &self,
        rebuilt: &Self,
        protected: &BTreeSet<PinnedObjectId>,
    ) -> Option<PinnedObjectId> {
        let prior_keys: BTreeSet<AttachKey> = self.slot_by_key.keys().copied().collect();
        // Exact reuse assignments the extension will apply: migrated and
        // reclaimed keys cost no fresh cell, so they never count toward
        // what an object must shed. Freshness is counted by ownership —
        // the modules linked to a cell — not by key object, so a module
        // that only co-owns or forwards shared fresh cells still sheds
        // them instead of stranding them ownerless.
        let (migrated, reclaimed, _) = self.reuse_assignments(rebuilt);
        let mut fresh_of: BTreeMap<ModuleId, usize> = BTreeMap::new();
        for (key, position) in &rebuilt.slot_by_key {
            if prior_keys.contains(key) || migrated.contains_key(key) || reclaimed.contains_key(key)
            {
                continue;
            }
            let Some(slot) = rebuilt.slots.get(*position) else {
                continue;
            };
            for id in &slot.module_ids {
                *fresh_of.entry(*id).or_default() += 1;
            }
        }
        rebuilt
            .modules
            .iter()
            .enumerate()
            .filter(|(_, module)| !protected.contains(&module.object))
            .filter(|(_, module)| fresh_of.get(&module.id).copied().unwrap_or(0) > 0)
            .max_by(|(left_position, left), (right_position, right)| {
                (
                    Self::fallback_class_rank(left.admission_class),
                    left.key,
                    left_position,
                )
                    .cmp(&(
                        Self::fallback_class_rank(right.admission_class),
                        right.key,
                        right_position,
                    ))
            })
            .map(|(_, module)| module.object)
    }

    /// Admission-class rank for fallback victim order. Mirrors
    /// [`AdmissionClass`] admission order; unclassified modules shed last.
    fn fallback_class_rank(class: Option<&str>) -> u8 {
        if class == Some(AdmissionClass::ClosureArray.label()) {
            3
        } else if class == Some(AdmissionClass::Heuristic.label()) {
            2
        } else if class == Some(AdmissionClass::Corroborated.label()) {
            1
        } else {
            0
        }
    }

    /// Sheds one fallback victim. An object with no kept or reused cell is
    /// dropped whole and refused; an object that keeps cells keeps its
    /// module on them and omits only its fresh cells as a counted growth
    /// gap. Solely-owned fresh cells go back and the snapshot is
    /// renumbered; shared fresh cells stay for their surviving owners
    /// with the victim stripped from them — and re-owned from their
    /// remaining module ids, so a sole survivor reads sole-owned
    /// instead of ambiguous.
    fn shed_overflow_victim(&mut self, prior: &Self, object: PinnedObjectId, marker: &str) {
        let prior_keys: BTreeSet<AttachKey> = prior.slot_by_key.keys().copied().collect();
        let (migrated, reclaimed, _) = prior.reuse_assignments(self);
        let victim_ids: BTreeSet<ModuleId> = self
            .modules
            .iter()
            .filter(|module| module.object == object)
            .map(|module| module.id)
            .collect();
        // The victim's demand: owned rebuilt-active cells that are fresh
        // (neither kept nor reused) versus kept-or-reused ones. Solely
        // owned fresh cells are freed; shared ones are disclaimed.
        let mut fresh = 0usize;
        let mut kept = 0usize;
        let mut freed: BTreeSet<usize> = BTreeSet::new();
        let mut disclaimed: BTreeSet<usize> = BTreeSet::new();
        for (key, position) in &self.slot_by_key {
            let Some(slot) = self.slots.get(*position) else {
                continue;
            };
            if !slot.module_ids.iter().any(|id| victim_ids.contains(id)) {
                continue;
            }
            if prior_keys.contains(key) || migrated.contains_key(key) || reclaimed.contains_key(key)
            {
                kept += 1;
                continue;
            }
            fresh += 1;
            if !slot.module_ids.is_empty()
                && slot.module_ids.iter().all(|id| victim_ids.contains(id))
            {
                freed.insert(*position);
            } else {
                disclaimed.insert(*position);
            }
        }
        let capacity = self.admission_policy.endpoint_limit();
        let in_use = prior.slots.len();
        let retired = prior.retired_slots.len();
        let victim_module = self.modules.iter().find(|module| module.object == object);
        let path = victim_module
            .map(|module| module.path.clone())
            .unwrap_or_else(|| format!("object {object:?}"));
        let victim_class = victim_module.and_then(|module| module.admission_class);
        // Refusal holders mirror merge: active endpoints by owner object,
        // never the victim's own.
        let object_of: BTreeMap<ModuleId, PinnedObjectId> = self
            .modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect();
        let mut holding: BTreeMap<PinnedObjectId, usize> = BTreeMap::new();
        for slot in &self.slots {
            if !self.is_active(slot.index) {
                continue;
            }
            // Holders count kept and reused cells only: fresh demand the
            // fallback is about to shed holds no room yet.
            let key = AttachKey::of(slot);
            if !prior_keys.contains(&key)
                && !migrated.contains_key(&key)
                && !reclaimed.contains_key(&key)
            {
                continue;
            }
            for id in &slot.module_ids {
                if let Some(owner) = object_of.get(id) {
                    *holding.entry(*owner).or_default() += 1;
                }
            }
        }
        holding.remove(&object);
        let paths: BTreeMap<PinnedObjectId, &str> = self
            .modules
            .iter()
            .filter(|module| module.object != object)
            .map(|module| (module.object, module.path.as_str()))
            .collect();
        // Reserve mirror of merge's Detailed rule: heuristic and closure
        // victims name the reserve in a shared scope, or once churn has
        // retired slots the snapshot no longer lists.
        let shared = self.admission_scope == AdmissionScope::Shared;
        let churn = prior
            .retired_keys
            .keys()
            .any(|key| !self.slot_by_key.contains_key(key));
        let leaves_reserve = matches!(
            victim_class,
            Some(class)
                if class == AdmissionClass::Heuristic.label()
                    || class == AdmissionClass::ClosureArray.label()
        );
        let reserve = (leaves_reserve && (shared || churn)).then(|| shared_scope_reserve(capacity));
        let mut stripped: Vec<usize> = Vec::new();
        if kept == 0 {
            let holders = slot_holders(&holding, &paths);
            let mut reason = CapacityRefusal {
                policy: self.admission_policy,
                needed: fresh,
                capacity,
                in_use,
                retired,
                holders,
                reserve,
                closure_tables: None,
                aim_hint: shared,
                naming_hint: false,
                counter_hint: self.counter_hint,
                unpublished: false,
                broad_admit: false,
            }
            .reason();
            reason.push_str(marker);
            let skipped = Skipped {
                subject: path,
                reason,
            };
            self.refused_module_objects
                .push((object, skipped.clone(), RefusalKind::CapacityWhole));
            self.modules_skipped.push(skipped);
            for (position, slot) in self.slots.iter_mut().enumerate() {
                if !slot.module_ids.iter().any(|id| victim_ids.contains(id)) {
                    continue;
                }
                slot.module_ids.retain(|id| !victim_ids.contains(id));
                stripped.push(position);
            }
            // Merge-refused groups contribute no skips or surfaces: the
            // victim's own records go with its module. Plan skips
            // partition by contributing module ahead of an orphaned tail;
            // on any other shape the records stay (evidence is kept,
            // never dropped). Scan-table surfaces are attributable by
            // path; interface and manifest surfaces carry none and stay,
            // as does a path a surviving module still owns.
            let merge_skips: Vec<Skipped> = self
                .modules
                .iter()
                .flat_map(|module| module.skipped.iter().cloned())
                .collect();
            let dropped_paths: Vec<String> = self
                .modules
                .iter()
                .filter(|module| module.object == object)
                .map(|module| module.path.clone())
                .collect();
            self.modules.retain(|module| module.object != object);
            debug_assert!(
                self.skipped.starts_with(&merge_skips),
                "plan skips partition by contributing module"
            );
            if self.skipped.starts_with(&merge_skips) {
                let orphaned = self.skipped[merge_skips.len()..].to_vec();
                let mut surviving: Vec<Skipped> = self
                    .modules
                    .iter()
                    .flat_map(|module| module.skipped.iter().cloned())
                    .collect();
                surviving.extend(orphaned);
                self.skipped = surviving;
            }
            let surviving_paths: BTreeSet<String> = self
                .modules
                .iter()
                .map(|module| module.path.clone())
                .collect();
            self.surfaces.retain(|surface| {
                !dropped_paths.iter().any(|path| {
                    !surviving_paths.contains(path)
                        && surface.source.len() > path.len()
                        && surface.source.starts_with(path.as_str())
                        && surface.source[path.len()..].starts_with(" table ")
                })
            });
        } else {
            let is_closure = victim_class == Some(AdmissionClass::ClosureArray.label());
            let holders = slot_holders(&holding, &paths);
            let mut reason = growth_omission_reason(&GrowthOmission {
                omitted: fresh,
                capacity,
                in_use,
                retired,
                kept,
                policy: self.admission_policy,
                holders: &holders,
                provider_remedies: !is_closure,
                counter_hint: self.counter_hint,
            });
            reason.push_str(marker);
            let omission = Skipped {
                subject: path,
                reason,
            };
            self.refused_module_objects.push((
                object,
                omission.clone(),
                RefusalKind::GrowthOmission,
            ));
            self.modules_skipped.push(omission);
            // Disclaim the shared fresh cells; the kept and reused cells
            // keep the module.
            for position in &disclaimed {
                if let Some(slot) = self.slots.get_mut(*position) {
                    if !slot.module_ids.iter().any(|id| victim_ids.contains(id)) {
                        continue;
                    }
                    slot.module_ids.retain(|id| !victim_ids.contains(id));
                    stripped.push(*position);
                }
            }
        }
        // Stripped cells keep the capture topology's owner: a sole
        // survivor owns its counts again instead of reading the
        // ambiguity the shed just removed. A cell owned by one module
        // again, with unaliased names, sheds the ambiguity mark with
        // it: the mark named the removed sharing, not the names. Cells
        // that stay shared, or whose names stay merged, keep it.
        for position in stripped {
            let owner = self
                .slots
                .get(position)
                .map(|slot| AggregateOwner::from_module_ids(&slot.module_ids));
            if let (Some(owner), Some(current)) = (owner, self.aggregate_owners.get_mut(position)) {
                *current = owner;
            }
            let sole = matches!(
                self.aggregate_owners.get(position),
                Some(AggregateOwner::Sole(_))
            );
            if sole
                && let Some(slot) = self.slots.get_mut(position)
                && !slot.aliased
            {
                slot.semantic_ambiguous = false;
            }
        }
        self.excise_freed_cells(&freed);
    }

    /// Gives freed cells back and renumbers the snapshot: slots, owners,
    /// retired and layout sets, revival memory and the attach index all
    /// follow the compaction, and capture memory is pruned to the cells
    /// the snapshot still holds.
    fn excise_freed_cells(&mut self, freed: &BTreeSet<usize>) {
        // Give the now-ownerless fresh cells back and renumber the snapshot.
        let old_len = self.slots.len();
        let mut old_to_new = vec![u32::MAX; old_len];
        let mut slots = Vec::with_capacity(old_len.saturating_sub(freed.len()));
        for (position, mut slot) in self.slots.drain(..).enumerate() {
            if freed.contains(&position) {
                continue;
            }
            slot.index = slots.len() as u32;
            old_to_new[position] = slot.index;
            slots.push(slot);
        }
        let mut owners = Vec::with_capacity(slots.len());
        for (position, owner) in self.aggregate_owners.drain(..).enumerate() {
            if !freed.contains(&position) {
                owners.push(owner);
            }
        }
        self.slots = slots;
        self.aggregate_owners = owners;
        self.retired_slots = self
            .retired_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new.get(*position).copied().unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new as usize)
            })
            .collect();
        self.standard_layout_slots = self
            .standard_layout_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new
                    .get(*position as usize)
                    .copied()
                    .unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new)
            })
            .collect();
        self.reproven_unfinished_slots = self
            .reproven_unfinished_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new
                    .get(*position as usize)
                    .copied()
                    .unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new)
            })
            .collect();
        for memory in [&mut self.retired_keys, &mut self.revivable] {
            retain_memory(memory, |position| {
                let new = old_to_new.get(position).copied().unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new as usize)
            });
        }
        let retired_slots = self.retired_slots.clone();
        self.slot_by_key = self
            .slots
            .iter()
            .enumerate()
            .filter(|(position, _)| !retired_slots.contains(position))
            .map(|(position, slot)| (AttachKey::of(slot), position))
            .collect();
        let slot_by_key = &self.slot_by_key;
        self.provisional_get_function_list
            .retain(|key, _| slot_by_key.contains_key(key));
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
        self.mutations.bump();
        self.prune_capture_memory();
    }

    pub(crate) fn validate_slot_index(&self) -> Result<(), String> {
        if self.counter_consumed_end as usize > self.slots.len() {
            return Err("consumed counter history extends past allocated slots".into());
        }
        if self.counter_consumed_end != 0
            && !matches!(self.admission_policy, AdmissionPolicy::Counters(_))
        {
            return Err("consumed counter history requires counter admission policy".into());
        }
        if self.aggregate_owners.len() != self.slots.len() {
            return Err("aggregate-owner state does not match allocated slots".into());
        }
        self.admission_policy.validate_count(self.slots.len())?;
        let mut active_keys = BTreeSet::new();
        for (position, slot) in self.slots.iter().enumerate() {
            if slot.index as usize != position {
                return Err(format!(
                    "slot index {} does not match its allocated position {position}",
                    slot.index
                ));
            }
            let Some(descriptor) = crate::kinds::DESCRIPTORS.get(slot.descriptor_index as usize)
            else {
                return Err(format!(
                    "slot {} selects descriptor {} outside the fixed inventory",
                    slot.index, slot.descriptor_index
                ));
            };
            if slot.semantics != *descriptor {
                return Err(format!(
                    "slot {} semantics do not match fixed descriptor {}",
                    slot.index, slot.descriptor_index
                ));
            }
            if self.admission_policy.forces_count_only()
                && (slot.descriptor_index != 0
                    || slot.semantics != SlotSemantics::COUNT_ONLY
                    || slot.semantic_authorized)
            {
                return Err(format!(
                    "{} slot {} is not count-only",
                    self.admission_policy.count_only_subject(),
                    slot.index
                ));
            }
            if slot.descriptor_index != 0
                && (!slot.semantic_authorized
                    || slot.semantic_ambiguous
                    || slot.module_ids.len() != 1)
            {
                return Err(format!(
                    "slot {} has a semantic descriptor without one unambiguous authorized owner",
                    slot.index
                ));
            }
            let key = AttachKey::of(slot);
            let indexed = self.slot_by_key.get(&key).copied();
            if self.retired_slots.contains(&position) {
                if indexed == Some(position) {
                    return Err(format!(
                        "retired slot {} remains attach-indexed",
                        slot.index
                    ));
                }
            } else {
                if !active_keys.insert(key) {
                    return Err(format!("duplicate exact target at slot {}", slot.index));
                }
                if indexed != Some(position) {
                    return Err(format!(
                        "slot {} is missing from the exact attach index",
                        slot.index
                    ));
                }
            }
        }
        for (key, position) in &self.slot_by_key {
            if *position >= self.slots.len() {
                return Err("exact attach index points outside the slot vector".into());
            }
            if self.retired_slots.contains(position) {
                return Err("exact attach index points to a retired slot".into());
            }
            if AttachKey::of(&self.slots[*position]) != *key {
                return Err("exact attach index key does not match its slot".into());
            }
        }
        // Structural checks only: `slots` is hand-mutated by legitimate
        // flows, so position, key and shape agreement are re-verified at
        // use (see `reclaim_assignment`), never here. An attach-indexed
        // (active) key may hold its retired other-shape generation.
        for remembered in self.retired_keys.values() {
            if remembered.is_empty() {
                return Err("a retired key remembers no generation".into());
            }
            for position in remembered.iter() {
                if !self.retired_slots.contains(&position) {
                    return Err(format!("retired key at slot {position} is not retired"));
                }
            }
        }
        for (key, remembered) in &self.revivable {
            let Some(known) = self.retired_keys.get(key) else {
                return Err("a revivable key has no retired memory".into());
            };
            for semantic in [true, false] {
                if let Some(position) = remembered.get(semantic)
                    && known.get(semantic) != Some(position)
                {
                    return Err(format!(
                        "revivable key at slot {position} has no retired memory"
                    ));
                }
            }
        }
        for (key, object) in &self.provisional_get_function_list {
            let Some(position) = self.slot_by_key.get(key).copied() else {
                return Err("provisional exact key is missing from attach index".into());
            };
            if self.retired_slots.contains(&position) || !self.is_active(position as u32) {
                return Err("provisional exact key points to a retired slot".into());
            }
            let slot = &self.slots[position];
            if AttachKey::of(slot) != *key {
                return Err("provisional exact key does not match its slot".into());
            }
            if slot.descriptor_index != 0
                || slot.semantics != SlotSemantics::COUNT_ONLY
                || slot.names != ["C_GetFunctionList"]
                || slot.semantic_authorized
                || slot.aliased
                || slot.fork_safe
                || slot.module_ids.len() != 1
            {
                return Err("provisional exact key names a non-provisional slot".into());
            }
            let module_id = slot.module_ids[0];
            let aggregate_ambiguous = match self.aggregate_owners.get(position) {
                Some(AggregateOwner::Sole(owner)) if *owner == module_id => false,
                Some(AggregateOwner::Ambiguous) => true,
                _ => return Err("provisional exact key has no valid aggregate owner".into()),
            };
            if slot.semantic_ambiguous && !aggregate_ambiguous {
                return Err("provisional sole-owner slot is semantically ambiguous".into());
            }
            let mut modules = self.modules.iter().filter(|module| module.id == module_id);
            let Some(module) = modules.next() else {
                return Err("provisional exact key names a missing module".into());
            };
            if modules.next().is_some() {
                return Err("provisional exact key names multiple modules".into());
            }
            if module.object != *object || slot.object != *object {
                return Err("provisional exact key provider object does not match".into());
            }
        }
        Ok(())
    }

    fn remap_modules(&self, rebuilt: &mut AttachPlan) -> Result<(), String> {
        let mut objects = BTreeSet::new();
        let mut next = self
            .modules
            .iter()
            .map(|module| module.id.0)
            .chain(
                self.slots
                    .iter()
                    .flat_map(|slot| slot.module_ids.iter().map(|id| id.0)),
            )
            .max()
            .map_or(0, |id| id + 1);
        let rebuilt_objects: BTreeSet<PinnedObjectId> =
            rebuilt.modules.iter().map(|module| module.object).collect();
        let new_identities = rebuilt.object_identities.clone();
        // Live modules keep their ids. Assigning them first means a
        // same-file donation below can never take an id that a module
        // still present in this rebuild owns.
        let mut reserved: BTreeSet<ModuleId> = BTreeSet::new();
        let mut stable_by_source: BTreeMap<ModuleId, ModuleId> = BTreeMap::new();
        for module in &rebuilt.modules {
            if !objects.insert(module.object) {
                return Err(format!("duplicate module object {:?}", module.object));
            }
            if let Some(old) = self.modules.iter().find(|old| old.object == module.object) {
                stable_by_source.insert(module.id, old.id);
                reserved.insert(old.id);
            }
        }
        // Returning objects without a live module: the still-retired slot
        // memory donates the historical id when the exact object returns,
        // when the same verified file identity returns (dev/ino/sha and
        // path match), or when the same file key+path returns and no
        // still-present module owns that id. One id is donated at most
        // once.
        for module in &rebuilt.modules {
            if stable_by_source.contains_key(&module.id) {
                continue;
            }
            let mut stable = self
                .retired_module_id(module, &reserved, &new_identities)
                .or_else(|| {
                    self.modules
                        .iter()
                        .find(|old| {
                            old.key == module.key
                                && old.path == module.path
                                && !reserved.contains(&old.id)
                                && !rebuilt_objects.contains(&old.object)
                        })
                        .map(|old| old.id)
                });
            if stable.is_some_and(|id| !reserved.insert(id)) {
                stable = None;
            }
            let stable = stable.unwrap_or_else(|| {
                let id = ModuleId(next);
                next += 1;
                reserved.insert(id);
                id
            });
            stable_by_source.insert(module.id, stable);
        }
        let mut source_ids = BTreeMap::new();
        for module in &mut rebuilt.modules {
            let source = module.id;
            let stable = stable_by_source[&source];
            if source_ids.insert(source, stable).is_some() {
                return Err(format!("duplicate rebuilt module id {}", source.0));
            }
            module.id = stable;
        }
        for slot in &mut rebuilt.slots {
            let mut ids = Vec::with_capacity(slot.module_ids.len());
            for source in &slot.module_ids {
                let Some(stable) = source_ids.get(source).copied() else {
                    return Err(format!(
                        "slot {} references missing rebuilt module {}",
                        slot.index, source.0
                    ));
                };
                ids.push(stable);
            }
            ids.sort();
            ids.dedup();
            slot.module_ids = ids;
        }
        Ok(())
    }

    /// Historical module id for a returning provider: a still-retired
    /// slot that named the exact object, or the same verified file
    /// identity (dev/ino/sha) at the same path, under one module id
    /// donates that id, so the returnee keeps its historical module
    /// identity across pin churn and its reclaimed indices stay owned by
    /// one module (no false ambiguity). Multi-module retired slots cannot
    /// donate (the id for this object is ambiguous there), and an id
    /// already spoken for in this remap is never donated twice.
    fn retired_module_id(
        &self,
        module: &ModuleSummary,
        in_use: &BTreeSet<ModuleId>,
        new_identities: &BTreeMap<PinnedObjectId, TargetObject>,
    ) -> Option<ModuleId> {
        let retired = |key: &AttachKey, position: &usize| -> Option<&Slot> {
            if !self.retired_slots.contains(position) {
                return None;
            }
            let slot = self.slots.get(*position)?;
            (AttachKey::of(slot) == *key).then_some(slot)
        };
        let donated = |slot: &Slot| -> Option<ModuleId> {
            match slot.module_ids.as_slice() {
                [id] if !in_use.contains(id) => Some(*id),
                _ => None,
            }
        };
        // Same exact pinned object returning.
        let same_object = self
            .retired_keys
            .iter()
            .filter(|(key, _)| key.object == module.object)
            .flat_map(|(key, remembered)| remembered.iter().map(move |position| (key, position)))
            .filter_map(|(key, position)| retired(key, &position))
            .find_map(donated);
        if same_object.is_some() {
            return same_object;
        }
        // Same verified file identity, independent of the pin ID: the
        // positive identity match that also gates cross-ID reclaim. Every
        // same-file retired generation is a donor candidate: a multi-id
        // generation cannot donate, but a later sole-owned one still can,
        // so the scan skips undonatable slots instead of stopping at the
        // first same-file slot.
        let new_identity = new_identities.get(&module.object)?;
        new_identity.sha256.as_ref()?;
        self.retired_keys
            .iter()
            .flat_map(|(key, remembered)| remembered.iter().map(move |position| (key, position)))
            .filter_map(|(key, position)| retired(key, &position))
            .filter(|slot| {
                slot.object_path == module.path
                    && self.object_identities.get(&slot.object) == Some(new_identity)
            })
            .find_map(donated)
    }
}

pub fn ensure_capacity(plan: &AttachPlan) -> Result<(), String> {
    let required = plan.slots.len();
    plan.admission_policy
        .validate_count(required)
        .map_err(|_| {
            let available = plan.admission_policy.endpoint_limit();
            format!(
                "attach plan requires {required} slots but only {available} are available; refusing to attach a prefix"
            )
        })
}

/// A stand-in object identity for slot fixtures in other modules' unit tests.
#[cfg(test)]
pub(crate) const TEST_OBJECT: ObjectKey = ObjectKey {
    device: Device { major: 8, minor: 1 },
    inode: 42,
};

#[cfg(test)]
pub(crate) const TEST_PINNED_OBJECT: PinnedObjectId = PinnedObjectId(42);

/// One attachable target as discovery reported it.
struct Target<'a> {
    /// The ordinal/operator label as decoded. Occurrence counting keys on this
    /// verbatim label, so the mislabel guard must NOT rewrite it here — the
    /// presented name is decided at slot building from `name_authorized`.
    name: &'a str,
    object: PinnedObjectId,
    object_path: &'a str,
    file_offset: u64,
    fork_safe: bool,
    semantic_authorized: bool,
    /// Layout-evidence label when this target's semantic authority is
    /// standard-layout scan evidence only (no manifest behind it);
    /// `None` for manifest/confirmed or unauthorized targets.
    standard_layout_evidence: Option<&'static str>,
    /// This target's table re-proves the standard layout except for scan
    /// finished-ness (see `reproven_unfinished_slots`): only ever true
    /// for denied scan targets, never for manifest targets or grants.
    reproven_unfinished: bool,
    /// Whether `name` may be presented as a PKCS#11 name: manifest targets are
    /// operator-authoritative, scan targets need linkage-or-manifest
    /// authorization for their table.
    name_authorized: bool,
    /// Why `name` cannot be presented, when it cannot: `Some` exactly
    /// when `name_authorized` is false. Slots whose final names stay
    /// unknown carry the union of their contributors' reasons.
    unproven: Option<UnprovenNames>,
    /// Index into the scan piece's `tables` this target was decoded from.
    /// `None` for manifest targets, which are authoritative and never capped.
    table: Option<usize>,
    /// The standard-list position this target was published at, with its
    /// table's location (`SlotOrdinal`); `None` for a non-standard label.
    ordinal: Option<SlotOrdinal>,
    /// Other standard names the target's object exports at this exact
    /// target, presented beside `name` when an export-corroborated table
    /// published it: an application reaches the target through any of them
    /// with `dlsym`, so the counts belong to the group.
    aliases: Vec<&'a str>,
}

/// Borrowed scan decode behind one scan piece, for evidence-ordered table
/// admission in `merge`. Manifest pieces carry `None`: their tables are
/// operator-authoritative, admitted whole or refused whole as before — except
/// that a module whose sources still list targets the capture attached for it
/// keeps those targets when what it needs next does not fit (G-03). An
/// attached module whose sources list none of them is refused whole, like a
/// new one.
struct ScanEvidence<'a> {
    tables: &'a [ScannedTable],
    interfaces: &'a [ScannedInterface],
    exports: ObjectExports<'a>,
}

/// Identity of one heuristic table for cross-view dedup: one object seen
/// from several processes decodes the same tables repeatedly, and the
/// per-object cap counts distinct tables, not decode instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TableKey {
    /// Version-word file offset plus decoded version: the same table however
    /// many views decoded it.
    Located { file_offset: u64, version: (u8, u8) },
    /// No file offset, so sameness is unprovable (runtime addresses are
    /// generation-local): each instance admits alone.
    Unlocated { piece: usize, table: usize },
}

fn table_key(piece: usize, index: usize, table: &ScannedTable) -> TableKey {
    match table.file_offset {
        Some(file_offset) => TableKey::Located {
            file_offset,
            version: table.version,
        },
        None => TableKey::Unlocated {
            piece,
            table: index,
        },
    }
}

/// One `--prearm-module` input lowered for `merge` (packet 6.13, R2-D1-1/2).
/// A pre-arm input selects a physical file; it carries no function claims.
/// Only offsets proved by an accompanying manifest (lowered separately) or
/// by defined ELF exports proved executable in held bytes (`proved`) lower
/// pre-mapping. Resolved fresh against the current pin set before each
/// build, like manifest resolution — never a stale id.
#[derive(Debug, Clone)]
pub struct PrearmPlanPiece {
    pub(crate) object: PinnedObjectId,
    pub(crate) key: ObjectKey,
    /// Operator spelling: messages and the module path only, never identity.
    pub(crate) path: String,
    /// Standard-name `.dynsym` definitions proved executable in held bytes.
    pub(crate) proved: Vec<(String, u64)>,
    /// Standard-name exports not proved executable: disclosed as skipped,
    /// never attached pre-mapping.
    pub(crate) non_executable: Vec<(String, u64)>,
}

/// One module lowered for `merge`.
struct Discovered<'a> {
    object: PinnedObjectId,
    key: ObjectKey,
    path: &'a str,
    /// The scanned piece's opened file matched an operator-named `--module`
    /// input (scan-time match, carried from
    /// [`crate::discovery::scan::ScannedModule::module_hint`]). The
    /// operator-named closure exception reads it; manifest and prearm
    /// pieces carry `false`.
    module_named: bool,
    source: &'static str,
    tables: Vec<TableSummary>,
    interfaces: usize,
    surfaces: Vec<SurfaceSummary>,
    /// Published table slots seen, including the NULL ones that became `skipped`.
    entries_seen: usize,
    targets: Vec<Target<'a>>,
    skipped: Vec<Skipped>,
    scan_evidence: Option<ScanEvidence<'a>>,
}

/// A slot under construction: the names and modules claiming one target.
struct Building {
    object: PinnedObjectId,
    object_path: String,
    file_offset: u64,
    name_authority: BTreeMap<String, bool>,
    /// Why contributors' labels are unpresentable, when they are: kept
    /// only while the final names stay unknown (an authorized name
    /// displaces both `unknown` and its reasons).
    unproven: BTreeSet<UnprovenNames>,
    fork_safe: bool,
    module_ids: Vec<ModuleId>,
    standard_layout_evidence: Option<&'static str>,
    confirmed_authority: bool,
    /// Re-proof across every contributing scan table (`None` until the
    /// first one): a slot carries only when each table claiming it
    /// re-proves, so one genuinely denied table vetoes the whole slot.
    reproven_unfinished: Option<bool>,
}

/// Occurrence-deduped decoded counts for one merge group: a manifest
/// corroborating a scanned entry names the same occurrence and is counted
/// once. Generic over borrowed (`&str`, for [`decoded_occurrence_count`]) and
/// owned (`String`, for the conservative cursor's strided recount) names.
#[derive(Debug, Default)]
struct OccurrenceCounter<N, S> {
    targets: BTreeSet<(N, PinnedObjectId, u64, usize)>,
    skips: BTreeSet<(&'static str, S, S, usize)>,
}

impl<N: Ord + Clone, S: Ord + Clone> OccurrenceCounter<N, S> {
    fn feed_target(
        &mut self,
        within: &mut BTreeMap<(N, PinnedObjectId, u64), usize>,
        name: N,
        object: PinnedObjectId,
        file_offset: u64,
    ) {
        let occurrence = within
            .entry((name.clone(), object, file_offset))
            .or_insert(0usize);
        self.targets
            .insert((name, object, file_offset, *occurrence));
        *occurrence += 1;
    }

    fn feed_skip(
        &mut self,
        within: &mut BTreeMap<(S, S), usize>,
        source: &'static str,
        subject: S,
        reason: S,
    ) {
        let occurrence = within
            .entry((subject.clone(), reason.clone()))
            .or_insert(0usize);
        self.skips.insert((source, subject, reason, *occurrence));
        *occurrence += 1;
    }

    fn count(&self) -> usize {
        self.targets.len() + self.skips.len()
    }

    // consumed by T4: the cursor clears the counter per group; merge never does.
    #[allow(dead_code)]
    fn clear(&mut self) {
        self.targets.clear();
        self.skips.clear();
    }
}

fn decoded_occurrence_count(group: &[Discovered<'_>]) -> usize {
    // One piece cannot repeat an occurrence: its k-th equal target (or
    // skip) is numbered k, so every fed tuple is distinct and the set
    // would hold exactly one per feed. Only corroborating pieces of one
    // group can meet on an occurrence.
    if let [module] = group {
        return module.targets.len() + module.skipped.len();
    }
    decoded_occurrence_count_by_set(group)
}

fn decoded_occurrence_count_by_set(group: &[Discovered<'_>]) -> usize {
    let mut counter: OccurrenceCounter<&str, &str> = OccurrenceCounter::default();
    for module in group {
        debug_assert_eq!(
            module.entries_seen,
            module.targets.len() + module.skipped.len()
        );
        let mut target_occurrences = BTreeMap::new();
        for target in &module.targets {
            counter.feed_target(
                &mut target_occurrences,
                target.name,
                target.object,
                target.file_offset,
            );
        }
        let mut skip_occurrences = BTreeMap::new();
        for skip in &module.skipped {
            counter.feed_skip(
                &mut skip_occurrences,
                module.source,
                skip.subject.as_str(),
                skip.reason.as_str(),
            );
        }
    }
    counter.count()
}

/// Canonical `+`-join over scan/manifest/prearm piece sources. Order is
/// fixed (scan, manifest, prearm) so every combination renders exactly one
/// way on the module record. Piece sources are closed — `lower_scanned`
/// says `"scan"`, `lower_manifest` says `"manifest"`, `lower_prearm` says
/// `"prearm"` — so an unrecognized side falls back to the other side rather
/// than inventing a label.
fn join_source(left: &'static str, right: &'static str) -> &'static str {
    if left == right {
        return left;
    }
    let has = |source: &'static str, part: &str| source.split('+').any(|piece| piece == part);
    let scan = has(left, "scan") || has(right, "scan");
    let manifest = has(left, "manifest") || has(right, "manifest");
    let prearm = has(left, "prearm") || has(right, "prearm");
    match (scan, manifest, prearm) {
        (true, true, true) => "scan+manifest+prearm",
        (true, true, false) => "scan+manifest",
        (true, false, true) => "scan+prearm",
        (false, true, true) => "manifest+prearm",
        (true, false, false) => "scan",
        (false, true, false) => "manifest",
        (false, false, true) => "prearm",
        (false, false, false) => left,
    }
}

#[allow(clippy::too_many_arguments)]
fn merge(
    discovered: Vec<Discovered<'_>>,
    vendor_interfaces: usize,
    interface_list: String,
    new_identities: &BTreeMap<PinnedObjectId, TargetObject>,
    allocated: ExistingAllocation<'_>,
    broad_admit: bool,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    let capacity = admission_policy.endpoint_limit();
    let existing_slots = allocated.active;
    // Reuse (Detailed only): cleared retired keys reoccupy their old
    // positions at extend, so they cost no new slot. Counters publish by
    // position and Inventory owns its own budget — neither reuses, and
    // their revivable input stays empty. Cross-ID same-file reclaim reads
    // the same clearance plus the prior plan's known identities: a new pin
    // for the same file reuses a revivable retired index with the same
    // file offset, path, names/descriptor and a positive identity match.
    let revival_allowed = matches!(admission_policy, AdmissionPolicy::Detailed(_));
    let memory = RetiredMemory {
        revivable: allocated.revivable,
        retired_keys: allocated.retired_keys,
        retired_slots: allocated.retired_slots,
        slots: allocated.prior_slots,
        identities: allocated.prior_identities,
    };
    let mut claimed_positions: BTreeSet<usize> = BTreeSet::new();
    let mut reclaimed: BTreeMap<AttachKey, usize> = BTreeMap::new();
    let mut groups: Vec<Vec<Discovered<'_>>> = Vec::new();
    let mut group_positions: BTreeMap<PinnedObjectId, usize> = BTreeMap::new();
    for module in discovered {
        let position = *group_positions.entry(module.object).or_insert_with(|| {
            let position = groups.len();
            groups.push(Vec::new());
            position
        });
        groups[position].push(module);
    }

    // Admission is decided first — in value order for a shared scope — and
    // modules are built afterwards in discovery order, so module IDs, slot
    // order and record order stay what discovery saw whichever order decided
    // admission. A named scope decides in discovery order: first-come.
    let shared = admission_scope == AdmissionScope::Shared;
    let classes: Vec<(AdmissionClass, usize)> =
        groups.iter().map(|group| admission_class(group)).collect();
    // Gross fresh demand per group: distinct exact targets not already
    // active. Computed once before ordering and ignoring cross-group
    // claiming, so it is order-independent. Small providers decide
    // first within their class, so more of the machine stays watched
    // when slots get scarce.
    let demands: Vec<usize> = groups
        .iter()
        .map(|group| {
            group
                .iter()
                .flat_map(|module| &module.targets)
                .map(|target| AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .filter(|key| !existing_slots.contains_key(key))
                .collect::<BTreeSet<_>>()
                .len()
        })
        .collect();
    let mut order: Vec<usize> = (0..groups.len()).collect();
    if shared {
        order.sort_by_key(|&position| {
            (
                classes[position],
                demands[position],
                groups[position][0].key,
                position,
            )
        });
    } else {
        // Named scope keeps first-come discovery order for providers, but a
        // recognized proxy closure array is decided last in every scope, so
        // providers claim the room first; the first-plan rule plus the
        // reserve cap below keep an early prefix from crowding out a
        // provider decoded later. Stable, so discovery order holds within
        // each partition.
        order.sort_by_key(|&position| classes[position].0 == AdmissionClass::ClosureArray);
    }
    let reserve = shared_scope_reserve(capacity);
    // Exact targets claimed by more than one discovered object. Building
    // marks such a slot shared — count-only with descriptor 0 — whatever the
    // admitting tables' evidence, so a reclaim ticket for one is only honest
    // when no admission subset can change the shape: every claiming group
    // presents the same single name, no aliases, the same path, and its solo
    // build is count-only too. Otherwise the target is charged fresh, and a
    // full budget refuses its group as a counted gap.
    struct SharedShape<'a> {
        groups: usize,
        name: Option<&'a str>,
        path: Option<&'a str>,
        stable: bool,
        solo_count_only: bool,
    }
    let mut shared_shapes: BTreeMap<AttachKey, SharedShape<'_>> = BTreeMap::new();
    for group in &groups {
        let mut group_keys: BTreeSet<AttachKey> = BTreeSet::new();
        for module in group {
            for target in &module.targets {
                let key = AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                };
                group_keys.insert(key);
                let shape = shared_shapes.entry(key).or_insert_with(|| SharedShape {
                    groups: 0,
                    name: None,
                    path: None,
                    stable: true,
                    solo_count_only: true,
                });
                if !target.aliases.is_empty() {
                    shape.stable = false;
                }
                let presented = presented_name(target.name_authorized, target.name);
                match shape.name {
                    Some(known) if known != presented => shape.stable = false,
                    None => shape.name = Some(presented),
                    Some(_) => {}
                }
                match shape.path {
                    Some(known) if known != target.object_path => shape.stable = false,
                    None => shape.path = Some(target.object_path),
                    Some(_) => {}
                }
                let names = [presented.to_string()];
                let (descriptor, _) = crate::kinds::descriptor_index(&names);
                let solo = if admission_policy.forces_count_only() || !target.semantic_authorized {
                    0
                } else {
                    descriptor
                };
                if solo != 0 {
                    shape.solo_count_only = false;
                }
            }
        }
        for key in group_keys {
            if let Some(shape) = shared_shapes.get_mut(&key) {
                shape.groups += 1;
            }
        }
    }
    let shared_unstable: BTreeSet<AttachKey> = shared_shapes
        .into_iter()
        .filter(|(_, shape)| shape.groups > 1 && !(shape.stable && shape.solo_count_only))
        .map(|(key, _)| key)
        .collect();
    // PA-9/C1: the late-start prefix is granted only when the capture's
    // first plan also admitted a non-closure provider onto at least one
    // slot. An initial build IS the first plan: closures decide after every
    // provider in each scope, so this is known when a closure decides, and
    // it is set below as providers are admitted. A provider refused whole,
    // or one with nothing attachable, does not count. A rebuild carries
    // what its first plan held. A closure without such a provider in the
    // first plan is treated like a mid-capture one below (published tables
    // only, or the named exception), so a backend decoded later still fits.
    let mut first_plan_had_provider = match allocated.first_plan {
        Some(_) => allocated.first_plan_had_provider,
        None => false,
    };
    // PA-5 C1 plus the operator-named exception: the heuristic closure
    // prefix is allowed only for a closure object already mapped when the
    // capture's first plan was built (the late-start case), or whose
    // opened file matched an operator-named `--module` input. Any other
    // closure first mapped during the capture never gets the prefix; it
    // admits only its publication-authorized tables below. Generic object
    // identity only — no provider names, offsets or symbols.
    // Retired slots stay allocated for the capture lifetime; cleared
    // ones are reoccupied by same-target revival, and refusals say the
    // running retired count apart from the active endpoints.
    let retired = allocated.slots.saturating_sub(existing_slots.len());
    // Retired cells whose exact targets departed this discovery. A failed
    // attach also leaves an inactive cell, but its endpoint is still listed
    // and is retried; that is not the churn the named reserve protects a
    // later corroborated arrival from. Named scope arms the reserve only on
    // departed endpoints; Shared always reserves.
    let discovered_keys: BTreeSet<AttachKey> = groups
        .iter()
        .flat_map(|group| group.iter())
        .flat_map(|module| &module.targets)
        .map(|target| AttachKey {
            object: target.object,
            file_offset: target.file_offset,
        })
        .collect();
    let retired_churn = allocated
        .retired_keys
        .iter()
        .flat_map(|(key, remembered)| remembered.iter().map(move |position| (key, position)))
        .filter(|(key, position)| {
            allocated.retired_slots.contains(position) && !discovered_keys.contains(key)
        })
        .count();
    let paths: BTreeMap<PinnedObjectId, &str> = groups
        .iter()
        .map(|group| (group[0].object, group[0].path))
        .collect();
    // Active endpoints by provider object, for refusal messages: what the
    // current plan holds, updated as each module of this merge is decided.
    let mut holding: BTreeMap<PinnedObjectId, usize> = allocated
        .owned
        .iter()
        .map(|(object, keys)| (*object, keys.len()))
        .collect();
    // Exact targets an earlier-decided module of this merge admitted fresh.
    let mut claimed: BTreeSet<AttachKey> = BTreeSet::new();
    let mut decisions: Vec<Option<AdmissionDecision>> = (0..groups.len()).map(|_| None).collect();
    let mut uncorroborated_candidates = 0u64;
    let mut allocated_slots = allocated.slots;
    // Revived keys un-retire as groups admit: later refusals in this
    // merge report the running retired count, not the pre-merge one.
    let mut revived_total = 0usize;
    // PA-5 C1+M3: a closure array takes heuristic room only when no real
    // provider was refused whole or omitted its growth ahead of it. Closures
    // decide last, so this is known. A prefix never hides a loss.
    let mut provider_refused = false;
    let mut provider_omitted = false;
    for position in order {
        let group = &groups[position];
        let object = group[0].object;
        let path = group[0].path;
        let (class, table_count) = classes[position];
        let is_detailed_closure = class == AdmissionClass::ClosureArray
            && matches!(admission_policy, AdmissionPolicy::Detailed(_))
            && !broad_admit;
        // Late-start when the object was in the capture's first plan input
        // and that plan also held a non-closure provider (PA-9/C1). An
        // initial build's input IS its first plan; a rebuild compares
        // against the carried set and the carried provider flag. A closure
        // alone in the first plan reads as mid-capture everywhere below.
        let closure_late_start = match allocated.first_plan {
            None => true,
            Some(first) => first.contains(&object),
        } && first_plan_had_provider;
        // Operator-named exception: any scan piece of this object matched an
        // operator-named `--module` input at scan time. Generic object
        // identity only — no provider names, offsets or symbols.
        let closure_named = group.iter().any(|module| module.module_named);
        // PA-5 C1+M3 plus the operator-named exception, extended to every
        // scope by JK-22a: a Detailed closure array, late-start (PA-9/C1:
        // beside a provider in the first plan) or operator-named, with no
        // provider refused or omitted ahead of it, may take its
        // leading-templates prefix — a late-start named closure falls back
        // to it when whole does not fit, a mid-capture named one starts at
        // it — outside the reserve, so at least the reserve (128 of 512
        // slots) stays free and one later standard function list (at most
        // 104 entries) always fits; a second later provider may be refused
        // by name. Closures decide last in every scope, so backends claim
        // room first and keep attaching exactly; an unnamed closure admits
        // only its published tables below.
        let closure_prefix_allowed = is_detailed_closure
            && (closure_late_start || closure_named)
            && !provider_refused
            && !provider_omitted;
        // PA-5 C2+M4 as amended by JK-22a: shared scope admits every
        // non-operator, non-closure module whole or not at all; a Detailed
        // closure keeps whole only when late-start — an unnamed one still
        // skips whole for published-only below, a mid-capture named one
        // starts at its prefix attempt — and a prefix-allowed closure
        // retries as its reserve-capped prefix before published-only,
        // like a named scope.
        // Inventory/Counters and broad admit keep their complete-union whole.
        let whole_original = broad_admit
            || admission_policy.admits_complete_validated_union()
            || (class == AdmissionClass::ClosureArray
                && (!is_detailed_closure || closure_late_start))
            || (shared && class != AdmissionClass::Operator);
        // G-03: the exact targets this module already has attached — active
        // in the current plan with this module among their owners — that its
        // sources still list. Empty for a module new to the capture.
        let kept: BTreeSet<AttachKey> = allocated
            .owned
            .get(&object)
            .map(|owned| {
                group
                    .iter()
                    .flat_map(|module| &module.targets)
                    .map(|target| AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    })
                    .filter(|key| owned.contains(key))
                    .collect()
            })
            .unwrap_or_default();
        // A Detailed closure's whole and prefix budgets leave the reserve
        // free (M4); its published-only retry below uses the full budget, as
        // do corroborated tables. Detailed uncorroborated modules keep the
        // reserve in Shared always, and in Named once churn has retired
        // slots, so a provider corroborated later still fits; initial Named
        // builds keep first-come full capacity. Inventory/Counters keep
        // their scoped rule (Shared reserves, Named does not).
        let reserved = if is_detailed_closure {
            // A late-start named closure starts whole (reserve-capped,
            // M4); anything else starts published-only (full budget,
            // corroborated tables), except a mid-capture named closure,
            // which starts at the reserve-capped prefix attempt. The
            // passes below re-cap accordingly.
            closure_late_start
        } else if matches!(admission_policy, AdmissionPolicy::Detailed(_)) {
            // The reserve holds room for a *new* corroborated arrival. An
            // already-admitted heuristic module keeps its active endpoints
            // — they are already allocated, so re-admitting them adds
            // nothing to the budget — but its *new* growth still stops at
            // capacity - reserve. Letting a rescan grow into the reserve
            // would starve the corroborated provider the reserve protects;
            // the kept-only retry preserves the active footprint when that
            // growth is refused.
            class.leaves_reserve() && (shared || retired_churn > 0)
        } else {
            shared && class.leaves_reserve()
        };
        // Route A (publication-driven admission): an unnamed Detailed
        // closure admits published tables only, never a heuristic prefix,
        // in every scope and arrival order — except the bounded whole
        // below. Publication evidence is a live return, interface linkage,
        // a manifest, or export agreement
        // (`table_observation_authorized`); unpublished templates take no
        // slots, so a forwarding layer can never crowd out a provider.
        // Sole prefix exception, proven by the remote-client cell: an
        // operator-named closure (`--module <path>`) keeps its
        // reserve-capped prefix (whole first when late-start), because a
        // remote client's tables are only ever handed out before any
        // export probe can observe the return (the client module is
        // classed as a closure array).
        let closure_named_exception =
            is_detailed_closure && closure_named && closure_prefix_allowed;
        // Bounded whole: an unnamed Detailed closure already loaded beside
        // a provider when the capture started (PA-9/C1) tries whole first
        // when no provider was refused or omitted ahead of it (via
        // `closure_prefix_allowed`); the whole pass below admits it only
        // when its complete fresh target union fits one standard function
        // list. Generic object size only — no provider names. Decided
        // after every provider and outside the reserve, so a forwarding
        // layer can never crowd one out; anything bigger falls through to
        // published-only.
        let closure_bounded_whole =
            is_detailed_closure && closure_late_start && !closure_named && closure_prefix_allowed;
        let closure_published_only_first =
            is_detailed_closure && !closure_named_exception && !closure_bounded_whole;
        let budget = GroupBudget {
            policy: admission_policy,
            ceiling: if reserved {
                capacity.saturating_sub(reserve)
            } else {
                capacity
            },
        };
        // The demand a capacity check refused this module while it has
        // endpoints to keep. Admission then runs once more over `kept` alone:
        // the module keeps every endpoint it has, no prefix of its growth is
        // attached, and the growth is reported as omitted below. A module
        // with nothing to keep is refused whole, as before — unless Part 0
        // prefix fallback retries it as a leading-templates prefix below.
        let mut refused_growth: Option<BTreeSet<AttachKey>> = None;
        // The refused table — the strongest one, or a non-leading one that
        // holds kept endpoints: its endpoints are all in the omission
        // record, never also counted as spill.
        let mut refused_top: Option<TableKey> = None;
        // Spill accounting is per admission pass: the kept-only retry
        // recounts this module's spill from scratch, so the first pass's
        // counts are discarded before retrying. Otherwise every table the
        // first pass spilled before the refusal would be counted again on
        // the retry — a double spill alongside the omission.
        let spill_baseline = uncorroborated_candidates;
        // Route A: a Detailed closure starts published-only and never
        // retries as a heuristic prefix — except an operator-named
        // mid-capture closure, which starts at its reserve-capped prefix
        // attempt (the remote-client exception), and an unnamed
        // bounded-whole closure, which starts at whole and falls through
        // to published-only when whole is refused.
        let mut use_prefix_fallback =
            is_detailed_closure && !closure_late_start && closure_prefix_allowed;
        let mut use_published_fallback = false;
        // JK-22a: a shared-scope Detailed ordinary provider refused whole
        // retries as its leading-tables prefix (the same strongest-first
        // per-table path a named scope admits by) under its unchanged
        // reserve-aware budget. Operator (manifest) modules stay whole —
        // operator-attested targets are admitted whole or refused whole —
        // and Inventory/Counters/broad keep their complete-union whole.
        let provider_prefix_allowed = matches!(admission_policy, AdmissionPolicy::Detailed(_))
            && shared
            && !broad_admit
            && matches!(
                class,
                AdmissionClass::Corroborated | AdmissionClass::Heuristic
            );
        let mut use_provider_prefix_fallback = false;
        // Function-level partial is the last resort before a whole
        // refusal: a provider that fits neither whole nor as a table
        // prefix still attaches its most important functions. Same
        // scope as the table prefix — operator modules stay whole.
        let provider_partial_allowed = provider_prefix_allowed;
        let mut use_provider_partial_fallback = false;
        // The one reclaim assignment this group's budget may ride free on:
        // computed here from the prior plan's cleared retired memory and the
        // returning targets' robust predicted shape, then committed on
        // admission. Merge, capacity validation and extend all apply this
        // exact set, one position per key and one key per position.
        let tickets = if revival_allowed {
            reclaim_tickets(
                group,
                &memory,
                new_identities,
                existing_slots,
                &claimed,
                &claimed_positions,
                admission_policy,
                &shared_unstable,
            )
        } else {
            BTreeMap::new()
        };
        // Set when this pass refuses an unpublished closure limited to its
        // published tables: no capacity check failed, so the refusal states
        // no demand and leaves a named capture free to start.
        let mut awaiting_publication;
        let outcome = 'admission: loop {
            awaiting_publication = false;
            let published_only = closure_published_only_first || use_published_fallback;
            let whole = if published_only
                || (closure_prefix_allowed && use_prefix_fallback)
                || use_provider_prefix_fallback
                || use_provider_partial_fallback
            {
                false
            } else {
                whole_original
            };
            let kept_only = refused_growth.is_some();
            // A closure prefix never takes the reserve's slots, so at least
            // the reserve stays free and one later standard function list
            // (at most 104 entries) always fits (M4: whole respects the cap
            // too); a second later provider may be refused by name. The published-only retry uses the full
            // budget: corroborated tables are not held out of the reserve.
            let budget = if published_only {
                GroupBudget {
                    policy: admission_policy,
                    ceiling: capacity,
                }
            } else if closure_prefix_allowed && use_prefix_fallback {
                GroupBudget {
                    policy: admission_policy,
                    ceiling: budget.ceiling.min(capacity.saturating_sub(reserve)),
                }
            } else {
                budget
            };
            let admissible = |key: &AttachKey| !kept_only || kept.contains(key);
            let refused: BTreeSet<AttachKey> = 'refused: {
                // Manifest targets are operator-authoritative: admitted whole, and the
                // module is refused whole when even they exceed the remaining budget
                // (a module with endpoints to keep keeps them instead, above).
                let manifest_wanted: BTreeSet<AttachKey> = group
                    .iter()
                    .filter(|module| module.scan_evidence.is_none())
                    .flat_map(|module| &module.targets)
                    .map(|target| AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    })
                    .filter(|target| {
                        admissible(target)
                            && !claimed.contains(target)
                            && !existing_slots.contains_key(target)
                            && !tickets.contains_key(target)
                    })
                    .collect();
                if budget
                    .checked_required(allocated_slots, manifest_wanted.len())
                    .is_err()
                {
                    break 'refused manifest_wanted;
                }
                // Scan tables admit in publication-evidence order. Corroborated tables
                // (interface-linked, manifest/live-return supported) bypass the
                // per-object cap, subject only to the global budget with atomic
                // whole-module refusal; unresolved heuristic tables admit until the
                // per-object cap, and their spill is counted, never slotted. Linkage
                // is preferred, never gated: unlinked tables still admit in turn, so
                // scan-only capture of never-called legacy providers keeps working.
                // One object seen from several views decodes the same tables
                // repeatedly: distinct tables admit once, scored by the strongest
                // instance. Publication is retained independently: a weaker
                // opaque observation must survive a stronger unobserved view.
                let mut distinct: BTreeMap<TableKey, (TableEvidenceScore, usize, bool)> =
                    BTreeMap::new();
                let mut sequence = 0usize;
                for (piece, module) in group.iter().enumerate() {
                    let Some(evidence) = &module.scan_evidence else {
                        continue;
                    };
                    for index in order_tables_by_evidence(
                        evidence.tables,
                        evidence.interfaces,
                        &[],
                        &[],
                        &evidence.exports,
                    ) {
                        let score = table_evidence_score(
                            index,
                            evidence.tables,
                            evidence.interfaces,
                            &[],
                            &[],
                            &evidence.exports,
                        );
                        let key = table_key(piece, index, &evidence.tables[index]);
                        let observed =
                            table_observation_authorized(&evidence.tables[index], &score);
                        distinct
                            .entry(key)
                            .and_modify(|slot| {
                                slot.0 = slot.0.max(score);
                                slot.2 |= observed;
                            })
                            .or_insert_with(|| {
                                let slot = (score, sequence, observed);
                                sequence += 1;
                                slot
                            });
                    }
                }
                let mut ordered: Vec<(TableKey, TableEvidenceScore, usize, bool)> = distinct
                    .into_iter()
                    .map(|(key, (score, sequence, observed))| (key, score, sequence, observed))
                    .collect();
                // Actual observations precede heuristics even when their API
                // names are uncertain. Remaining ties retain evidence order.
                ordered.sort_by(|left, right| {
                    right
                        .3
                        .cmp(&left.3)
                        .then_with(|| right.1.cmp(&left.1))
                        .then_with(|| left.2.cmp(&right.2))
                });
                // Every scan target of this group, by distinct table, for marginal
                // budget accounting across views of one object.
                let mut keys_of: BTreeMap<TableKey, BTreeSet<AttachKey>> = BTreeMap::new();
                for (piece, module) in group.iter().enumerate() {
                    let Some(evidence) = &module.scan_evidence else {
                        continue;
                    };
                    for target in &module.targets {
                        let Some(index) = target.table else { continue };
                        let Some(table) = evidence.tables.get(index) else {
                            continue;
                        };
                        let key = AttachKey {
                            object: target.object,
                            file_offset: target.file_offset,
                        };
                        if admissible(&key) {
                            keys_of
                                .entry(table_key(piece, index, table))
                                .or_default()
                                .insert(key);
                        }
                    }
                }
                // Reclaim tickets ride free: the shared predicate already
                // matched each to one retired position (same target, or new
                // pin of the same file with a positive identity match).
                let is_fresh = |key: &AttachKey| {
                    !claimed.contains(key)
                        && !existing_slots.contains_key(key)
                        && !tickets.contains_key(key)
                };
                // A table the module already has attached must never spill:
                // its kept endpoints would vanish from the snapshot and
                // retire. Its fresh demand, when it holds any kept endpoint,
                // routes to the refused-growth retry instead (G-03).
                let kept_demand = |key: &TableKey| -> Option<BTreeSet<AttachKey>> {
                    let keys = keys_of.get(key)?;
                    keys.iter()
                        .any(|candidate| kept.contains(candidate))
                        .then(|| {
                            keys.iter()
                                .filter(|candidate| is_fresh(candidate))
                                .copied()
                                .collect()
                        })
                };
                // All-or-nothing refusal survives only here: when even the strongest
                // table exceeds the remaining global budget, the module — scan and
                // manifest parts alike — is refused whole (or, with endpoints to keep,
                // kept on them alone, above). A manifest subset must not reattach an
                // oversized scan as a prefix.
                // Route A: under published-only the strongest heuristic
                // table is irrelevant — it never attaches. The published
                // union check below is the only capacity gate. The
                // function-level pass skips both: it subsets tables.
                if !published_only
                    && !use_provider_partial_fallback
                    && let Some((top, _, _, _)) = ordered.first()
                {
                    let top_fresh: BTreeSet<AttachKey> = keys_of
                        .get(top)
                        .map(|keys| keys.iter().filter(|key| is_fresh(key)).copied().collect())
                        .unwrap_or_default();
                    if budget
                        .checked_required(allocated_slots, top_fresh.len())
                        .is_err()
                    {
                        refused_top = Some(*top);
                        break 'refused top_fresh;
                    }
                }
                // Published tables bypass the per-object cap but stay atomic: their
                // union with the manifest subset must fit the remaining global budget,
                // else the whole module is refused. A published spill would be neither
                // an honest refusal nor an honest uncorroborated count, so it never
                // spills — it refuses.
                let mut fresh: BTreeSet<AttachKey> = manifest_wanted;
                let mut admitted: BTreeSet<TableKey> = BTreeSet::new();
                let published: Vec<TableKey> = ordered
                    .iter()
                    .filter(|(_, _, _, observed)| *observed)
                    .map(|(key, _, _, _)| *key)
                    .collect();
                let mut published_union = fresh.clone();
                for key in &published {
                    if let Some(keys) = keys_of.get(key) {
                        published_union.extend(keys.iter().filter(|key| is_fresh(key)).copied());
                    }
                }
                if !use_provider_partial_fallback
                    && budget
                        .checked_required(allocated_slots, published_union.len())
                        .is_err()
                {
                    break 'refused published_union;
                }
                // Published-union atomicity is replaced on the
                // function-level pass only: it subsets tables, so nothing
                // is pre-admitted here.
                if !use_provider_partial_fallback {
                    fresh = published_union;
                    // Empty published tables cost nothing: admitted, never spilled, never
                    // counted — they are corroborated, not uncorroborated.
                    admitted.extend(published.iter().copied());
                }
                // Unresolved heuristic tables admit strongest-first until the
                // per-object cap or the remaining global budget; the spill is
                // uncorroborated evidence, never slots.
                //
                // Broad (Task 1.6 experiment) instead demands the complete validated
                // set: every table's targets must fit the remaining global budget or
                // the module refuses whole, like a published over-budget module. A
                // strongest-prefix plus spill would break the dormant-activation
                // promise (spill is informational, never PARTIAL), so broad never
                // spills — it refuses, loudly, with the same shape. Empty tables cost
                // nothing either way and admit, never spilling.
                // Part 0: prefix fallback reports its covered templates; whole
                // admission and provider K4 spill report nothing here. The
                // JK-22a provider fallback reports its attached endpoints
                // beside its needed endpoints instead.
                let mut closure_prefix: Option<(usize, usize)> = None;
                let mut closure_published_partial: Option<(usize, usize)> = None;
                let mut provider_prefix: Option<(usize, usize)> = None;
                let mut partial_pick: Option<(BTreeSet<AttachKey>, usize, usize)> = None;
                if use_provider_partial_fallback {
                    // Function-level partial: the tier-greedy subset under
                    // the same reserve-aware budget. Tier 0 of every table
                    // first, then tier-1 families (globally atomic — an
                    // Init is never split from its continuations) and
                    // singletons, then tier 2; table order, then ordinal,
                    // inside each phase. Revivable keys ride free.
                    let table_pos: BTreeMap<TableKey, usize> = ordered
                        .iter()
                        .enumerate()
                        .map(|(pos, (key, _, _, _))| (*key, pos))
                        .collect();
                    // Key -> (table position, tier, ordinal, table, family).
                    let mut key_info: BTreeMap<AttachKey, (usize, u8, u16, TableKey, Option<u8>)> =
                        BTreeMap::new();
                    for (piece, module) in group.iter().enumerate() {
                        let Some(evidence) = &module.scan_evidence else {
                            continue;
                        };
                        for target in &module.targets {
                            let Some(index) = target.table else {
                                continue;
                            };
                            let Some(table) = evidence.tables.get(index) else {
                                continue;
                            };
                            let key = AttachKey {
                                object: target.object,
                                file_offset: target.file_offset,
                            };
                            if !admissible(&key) {
                                continue;
                            }
                            let chargeable = is_fresh(&key);
                            let free = tickets.contains_key(&key) && !claimed.contains(&key);
                            if !chargeable && !free {
                                continue;
                            }
                            let tkey = table_key(piece, index, table);
                            let Some(pos) = table_pos.get(&tkey).copied() else {
                                continue;
                            };
                            let canonical = canonical_partial_name(target);
                            let tier = partial_tier(canonical);
                            let ordinal = target.ordinal.map(|o| o.ordinal).unwrap_or(u16::MAX);
                            let family = partial_family(canonical);
                            key_info
                                .entry(key)
                                .or_insert((pos, tier, ordinal, tkey, family));
                        }
                    }
                    let mut needed_set = fresh.clone();
                    needed_set.extend(key_info.keys().filter(|key| is_fresh(key)).copied());
                    if key_info.is_empty() {
                        break 'refused needed_set;
                    }
                    // If tier 0 of the strongest table alone does not fit,
                    // the module is refused whole — never "3 of 104" noise.
                    let tier0_cost: usize = key_info
                        .iter()
                        .filter(|(key, (pos, tier, _, _, _))| {
                            *pos == 0 && *tier == 0 && is_fresh(key)
                        })
                        .count();
                    if budget
                        .checked_required(allocated_slots, tier0_cost)
                        .is_err()
                    {
                        break 'refused needed_set;
                    }
                    let fits = |spent: usize, cost: usize| {
                        budget
                            .checked_required(allocated_slots + spent, cost)
                            .is_ok()
                    };
                    let mut tier0: Vec<(usize, u16, AttachKey)> = Vec::new();
                    let mut families: BTreeMap<u8, Vec<(usize, u16, AttachKey)>> = BTreeMap::new();
                    let mut singletons: Vec<(usize, u16, AttachKey)> = Vec::new();
                    let mut tier2: Vec<(usize, u16, AttachKey)> = Vec::new();
                    for (key, (pos, tier, ordinal, _, family)) in &key_info {
                        match (tier, family) {
                            (0, _) => tier0.push((*pos, *ordinal, *key)),
                            (1, Some(family)) => families
                                .entry(*family)
                                .or_default()
                                .push((*pos, *ordinal, *key)),
                            (1, None) => singletons.push((*pos, *ordinal, *key)),
                            _ => tier2.push((*pos, *ordinal, *key)),
                        }
                    }
                    tier0.sort();
                    singletons.sort();
                    tier2.sort();
                    let mut family_order: Vec<(usize, u16, u8)> = families
                        .iter()
                        .map(|(family, members)| {
                            let (pos, ordinal, _) = members
                                .iter()
                                .min()
                                .copied()
                                .expect("families hold members");
                            (pos, ordinal, *family)
                        })
                        .collect();
                    family_order.sort();
                    let mut chosen: BTreeSet<AttachKey> = BTreeSet::new();
                    let mut spent_fresh = 0usize;
                    for (_, _, key) in &tier0 {
                        let cost = usize::from(is_fresh(key));
                        if fits(spent_fresh, cost) {
                            chosen.insert(*key);
                            spent_fresh += cost;
                        }
                    }
                    for (_, _, family) in &family_order {
                        let members = &families[family];
                        let cost: usize =
                            members.iter().filter(|(_, _, key)| is_fresh(key)).count();
                        if fits(spent_fresh, cost) {
                            for (_, _, key) in members {
                                chosen.insert(*key);
                            }
                            spent_fresh += cost;
                        }
                    }
                    for (_, _, key) in singletons.iter().chain(tier2.iter()) {
                        let cost = usize::from(is_fresh(key));
                        if fits(spent_fresh, cost) {
                            chosen.insert(*key);
                            spent_fresh += cost;
                        }
                    }
                    if chosen.is_empty() {
                        break 'refused needed_set;
                    }
                    fresh.extend(chosen.iter().filter(|key| is_fresh(key)).copied());
                    for key in &chosen {
                        if let Some((_, _, _, tkey, _)) = key_info.get(key) {
                            admitted.insert(*tkey);
                        }
                    }
                    partial_pick = Some((chosen, fresh.len(), needed_set.len()));
                } else if whole {
                    let mut scan_union = fresh.clone();
                    for (key, _, _, _) in &ordered {
                        if let Some(keys) = keys_of.get(key) {
                            scan_union.extend(keys.iter().filter(|key| is_fresh(key)).copied());
                        }
                    }
                    // Bounded whole: an unnamed already-loaded layer admits
                    // whole only when its complete fresh target union fits
                    // one standard function list; anything bigger is
                    // refused here and retried published-only below, so a
                    // forwarding layer can never crowd out a provider.
                    if closure_bounded_whole && scan_union.len() > LARGEST_STANDARD_TABLE_ENTRIES {
                        break 'refused scan_union;
                    }
                    if budget
                        .checked_required(allocated_slots, scan_union.len())
                        .is_err()
                    {
                        break 'refused scan_union;
                    }
                    fresh = scan_union;
                    admitted.extend(ordered.iter().map(|(key, _, _, _)| *key));
                } else {
                    let mut heuristic_admitted = 0usize;
                    let mut spent = false;
                    for (key, _, _, observed) in &ordered {
                        if *observed {
                            continue;
                        }
                        // A heuristic table with no attachable target costs nothing either
                        // way: counted as spill, never consuming the cap — unless it is
                        // the refused strongest table of a growth, whose endpoints the
                        // omission record already reports.
                        if keys_of.get(key).is_none_or(|keys| keys.is_empty()) {
                            if refused_top != Some(*key) {
                                uncorroborated_candidates += 1;
                            }
                            continue;
                        }
                        // Published-only admits no new heuristic table: every
                        // template spills as uncorroborated evidence, never
                        // slots — except a table holding kept endpoints,
                        // which routes to the kept-only retry (G-03) like any
                        // other kept table. Kept-only retries skip this block
                        // and preserve kept tables through the normal logic
                        // below.
                        if published_only && !kept_only {
                            if let Some(demand) = kept_demand(key) {
                                refused_top = Some(*key);
                                break 'refused demand;
                            }
                            if refused_top != Some(*key) {
                                uncorroborated_candidates += 1;
                            }
                            continue;
                        }
                        // The kept-only retry after a refused growth admits
                        // every table that still lists a kept endpoint: kept
                        // endpoints need no new slot, so the cap must not
                        // spill one of their tables and retire it (G-03).
                        if !kept_only && (spent || heuristic_admitted >= MAX_TABLES_PER_OBJECT) {
                            // A spent budget or a full cap still must not
                            // drop a table the module has attached: route
                            // to the refused-growth retry like a direct
                            // budget failure. Attached is not
                            // surviving-in-admitted-tables: a kept table
                            // with zero fresh demand still loses its kept
                            // endpoints when it spills, so empty demand
                            // routes too — the retry bypasses the cap and
                            // preserves them, while the omission below is
                            // suppressed for an empty total (an unchanged
                            // provider stays COMPLETE). Tables with
                            // nothing to keep still spill, counted once
                            // as uncorroborated.
                            if let Some(demand) = kept_demand(key) {
                                refused_top = Some(*key);
                                break 'refused demand;
                            }
                            uncorroborated_candidates += 1;
                            continue;
                        }
                        let marginal = keys_of.get(key).map_or(0, |keys| {
                            keys.iter()
                                .filter(|key| is_fresh(key) && !fresh.contains(key))
                                .count()
                        });
                        if budget
                            .checked_required(allocated_slots, fresh.len())
                            .and_then(|required| budget.checked_required(required, marginal))
                            .is_err()
                        {
                            // A table the module already has attached must not
                            // spill: its kept endpoints would vanish from the
                            // snapshot and retire. Route to the refused-growth
                            // retry like the leading table, so the kept
                            // endpoints stay and any growth is omitted
                            // explicitly — for empty demand too, as above:
                            // the retry preserves what a spill would drop,
                            // and the omission below is suppressed for an
                            // empty total. Tables with nothing to keep still
                            // spill, counted once as uncorroborated.
                            if !kept_only && let Some(demand) = kept_demand(key) {
                                refused_top = Some(*key);
                                break 'refused demand;
                            }
                            // The budget is spent: this table and every weaker one spill.
                            // Admission stays a strongest-evidence prefix — a strong
                            // table is never skipped to admit a weaker one.
                            uncorroborated_candidates += 1;
                            spent = true;
                            continue;
                        }
                        if let Some(keys) = keys_of.get(key) {
                            fresh.extend(keys.iter().filter(|key| is_fresh(key)).copied());
                        }
                        admitted.insert(*key);
                        heuristic_admitted += 1;
                    }
                    // PA-5 I4+M1: a prefix fallback that attaches nothing falls
                    // through to the whole refusal below, never a "0 of M"
                    // partial and never a panic. M counts every distinct
                    // table, published and heuristic alike.
                    if use_prefix_fallback && !published_only {
                        if admitted.is_empty() {
                            let full_union: BTreeSet<AttachKey> = keys_of
                                .values()
                                .flat_map(|keys| keys.iter().filter(|key| is_fresh(key)).copied())
                                .collect();
                            break 'refused full_union;
                        }
                        closure_prefix = Some((admitted.len(), ordered.len()));
                    }
                    // An already-loaded unnamed closure admitted
                    // published-only names its covered tables when it
                    // spills unpublished templates: templates handed
                    // out before the capture started can still be
                    // called. M counts every distinct table, published
                    // and heuristic alike, as in the prefix record
                    // above; K counts the attached (published) ones. A
                    // pass that attaches nothing refuses whole below
                    // (awaiting-publication), never "0 of M".
                    if published_only
                        && closure_late_start
                        && !closure_named
                        && admitted.len() < ordered.len()
                    {
                        closure_published_partial = Some((admitted.len(), ordered.len()));
                    }
                    // JK-22a: a provider fallback that attaches nothing falls
                    // through to the whole refusal below — the strongest
                    // table did not fit — never a "0 of N" partial. Tables
                    // vary in size, so the record counts endpoints.
                    if use_provider_prefix_fallback {
                        if fresh.is_empty() {
                            let full_union: BTreeSet<AttachKey> = keys_of
                                .values()
                                .flat_map(|keys| keys.iter().filter(|key| is_fresh(key)).copied())
                                .collect();
                            break 'refused full_union;
                        }
                        let mut needed = fresh.clone();
                        for keys in keys_of.values() {
                            needed.extend(keys.iter().filter(|key| is_fresh(key)).copied());
                        }
                        provider_prefix = Some((fresh.len(), needed.len()));
                    }
                    // A published-only pass that admits nothing (no published
                    // tables) is a whole refusal, never an empty admission:
                    // the heuristic set stays refused whole with its demand.
                    if published_only && admitted.is_empty() {
                        // Route A: published-only from the start (never a
                        // fallback after a failed whole or prefix) and
                        // unnamed: nothing published is the only reason —
                        // as is a bounded whole refused for size, which
                        // retried here. A named closure lands here only
                        // when a loss ahead blocked its prefix, keeping
                        // its refusal.
                        awaiting_publication = (closure_published_only_first
                            || closure_bounded_whole)
                            && !closure_named;
                        let full_union: BTreeSet<AttachKey> = keys_of
                            .values()
                            .flat_map(|keys| keys.iter().filter(|key| is_fresh(key)).copied())
                            .collect();
                        break 'refused full_union;
                    }
                }
                // Revivable keys this pass admits: they reoccupy retired
                // indices at extend, so they cost no new slot — but they
                // are claimed and held like fresh ones. Only admitted
                // tables (and whole-admitted manifest targets) revive; a
                // spilled table's keys stay retired. The kept-only retry
                // preserves kept endpoints alone and revives nothing.
                let revived: BTreeSet<AttachKey> = if kept_only || !revival_allowed {
                    BTreeSet::new()
                } else {
                    let mut revived = BTreeSet::new();
                    for key in &admitted {
                        if let Some(keys) = keys_of.get(key) {
                            revived.extend(
                                keys.iter()
                                    .filter(|key| {
                                        tickets.contains_key(key)
                                            && partial_pick
                                                .as_ref()
                                                .is_none_or(|(chosen, _, _)| chosen.contains(key))
                                    })
                                    .copied(),
                            );
                        }
                    }
                    for module in group.iter().filter(|module| module.scan_evidence.is_none()) {
                        for target in &module.targets {
                            let key = AttachKey {
                                object: target.object,
                                file_offset: target.file_offset,
                            };
                            if tickets.contains_key(&key) {
                                revived.insert(key);
                            }
                        }
                    }
                    revived
                };
                break 'admission Ok((
                    fresh,
                    admitted,
                    closure_prefix,
                    closure_published_partial,
                    provider_prefix,
                    revived,
                    partial_pick,
                ));
            };
            // Over `kept` alone nothing is fresh, so only the first pass
            // refuses; were that ever broken, the module is refused whole
            // rather than retried.
            debug_assert!(!kept_only, "kept endpoints alone need no new slot");
            // A whole-union policy refuses the group's complete fresh demand,
            // even when its manifest or strongest table failed first. Scan
            // targets without a valid table never enter that admission union.
            // A provider-prefix pass that refuses falls through to the whole
            // refusal below, so it reports the same complete demand.
            let refused = if whole || use_provider_prefix_fallback {
                group
                    .iter()
                    .flat_map(|module| {
                        module.targets.iter().filter(move |target| {
                            module.scan_evidence.as_ref().is_none_or(|evidence| {
                                target
                                    .table
                                    .is_some_and(|index| evidence.tables.get(index).is_some())
                            })
                        })
                    })
                    .map(|target| AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    })
                    .filter(|key| {
                        !claimed.contains(key)
                            && !existing_slots.contains_key(key)
                            && !tickets.contains_key(key)
                    })
                    .collect()
            } else {
                refused
            };
            if !kept_only && !kept.is_empty() {
                refused_growth = Some(refused);
                uncorroborated_candidates = spill_baseline;
                continue 'admission;
            }
            // Route A: an unnamed Detailed closure that started
            // published-only already ran it, so its refusal is terminal;
            // a bounded-whole one tried whole instead and falls through
            // to published-only below, never a prefix. An
            // operator-named closure walks the remote-client exception
            // chain instead: a late-start one tries whole, then its
            // prefix, then published-only, while a mid-capture one
            // starts at its prefix (`use_prefix_fallback` is already
            // set) and falls through to published-only.
            if is_detailed_closure
                && !closure_published_only_first
                && kept.is_empty()
                && (closure_late_start || use_prefix_fallback)
            {
                if closure_named
                    && closure_prefix_allowed
                    && !use_prefix_fallback
                    && !use_published_fallback
                {
                    use_prefix_fallback = true;
                    uncorroborated_candidates = spill_baseline;
                    refused_top = None;
                    continue 'admission;
                }
                if !use_published_fallback {
                    use_published_fallback = true;
                    uncorroborated_candidates = spill_baseline;
                    refused_top = None;
                    continue 'admission;
                }
            }
            // JK-22a: a shared-scope ordinary provider with nothing to keep
            // retries whole, then its leading-tables prefix; a prefix that
            // attaches nothing falls through to the whole refusal below, so
            // whole refusal stays exactly for a provider whose strongest
            // table does not fit within its reserve-aware budget, or whose
            // corroborated (published) tables together do not fit (the
            // published-union check above runs in both passes). Prefix and
            // whole never spill, so the baseline reset is exact.
            if provider_prefix_allowed && kept.is_empty() && !use_provider_prefix_fallback {
                use_provider_prefix_fallback = true;
                uncorroborated_candidates = spill_baseline;
                refused_top = None;
                continue 'admission;
            }
            if provider_partial_allowed && kept.is_empty() && !use_provider_partial_fallback {
                use_provider_partial_fallback = true;
                uncorroborated_candidates = spill_baseline;
                refused_top = None;
                continue 'admission;
            }
            break 'admission Err(refused);
        };
        let (
            fresh,
            admitted,
            closure_prefix,
            closure_published_partial,
            provider_prefix,
            revived,
            partial_pick,
        ) = match outcome {
            Ok(admission) => admission,
            Err(refused) => {
                if class != AdmissionClass::ClosureArray {
                    provider_refused = true;
                }
                holding.remove(&object);
                let refusal = CapacityRefusal {
                    policy: admission_policy,
                    needed: refused.len(),
                    capacity,
                    in_use: allocated_slots,
                    retired: retired.saturating_sub(revived_total),
                    holders: slot_holders(&holding, &paths),
                    reserve: reserved.then_some(reserve),
                    closure_tables: (class == AdmissionClass::ClosureArray).then_some(table_count),
                    aim_hint: shared,
                    naming_hint: is_detailed_closure
                        && !shared
                        && !closure_late_start
                        && !closure_named,
                    counter_hint,
                    unpublished: awaiting_publication,
                    broad_admit,
                };
                let reason = refusal.reason();
                let kind = if awaiting_publication {
                    RefusalKind::AwaitingPublication
                } else {
                    RefusalKind::CapacityWhole
                };
                // The kind and the wording agree at construction; later
                // rewordings keep the kind. One direction only: whole
                // refusals interpolate holder paths verbatim, so the text
                // oracle is not a whole-refusal invariant.
                debug_assert!(
                    kind != RefusalKind::AwaitingPublication
                        || is_closure_awaiting_publication(&reason),
                    "awaiting kind without awaiting wording: {reason}"
                );
                decisions[position] = Some(AdmissionDecision::Refused {
                    skipped: Skipped {
                        subject: path.to_string(),
                        reason,
                    },
                    kind,
                });
                continue;
            }
        };
        // PA-5 M3: a provider growth omission blocks the closure prefix
        // below — a prefix never hides a loss. Zero-demand preservation
        // (no record) does not block. A JK-22a provider prefix does not
        // block either: its remainder is a named partial gap beside the
        // closure's, and closures decide last, so providers already claimed
        // room first.
        if class != AdmissionClass::ClosureArray
            && let Some(demand) = &refused_growth
            && !demand.is_empty()
        {
            provider_omitted = true;
        }
        if allocated.first_plan.is_none()
            && class != AdmissionClass::ClosureArray
            && kept.len() + fresh.len() > 0
        {
            first_plan_had_provider = true;
        }
        allocated_slots = admission_policy
            .checked_required(allocated_slots, fresh.len())
            .expect("admitted target union was checked before allocation");
        revived_total += revived.len();
        // Commit only the tickets this admission revived: a spilled or
        // otherwise unbuilt table's ticket stays an unused claim, so it
        // cannot consume the retired position or mark its key claimed for
        // a later group of this merge.
        for (key, position) in tickets.iter().filter(|(key, _)| revived.contains(*key)) {
            claimed_positions.insert(*position);
            reclaimed.insert(*key, *position);
        }
        claimed.extend(fresh.iter().copied());
        claimed.extend(revived.iter().copied());
        holding.insert(object, kept.len() + fresh.len() + revived.len());
        decisions[position] = Some(AdmissionDecision::Admitted {
            admitted,
            refused_growth,
            kept,
            allocated_slots,
            closure_prefix,
            closure_published_partial,
            provider_prefix,
            partial_keys: partial_pick.as_ref().map(|(keys, _, _)| keys.clone()),
            provider_partial: partial_pick.map(|(_, attached, needed)| (attached, needed)),
        });
    }

    let mut positions: BTreeMap<(PinnedObjectId, u64), usize> = BTreeMap::new();
    let mut building: Vec<Building> = Vec::new();
    let mut slot_ordinals: BTreeMap<AttachKey, BTreeSet<SlotOrdinal>> = BTreeMap::new();
    let mut modules = Vec::new();
    let mut modules_skipped = Vec::new();
    let mut refused_module_objects = Vec::new();
    let mut skipped = Vec::new();
    let mut surfaces = Vec::new();
    let mut entries_seen = 0usize;
    for (position, (group, decision)) in groups.into_iter().zip(decisions).enumerate() {
        let key = group[0].key;
        let object = group[0].object;
        let path = group[0].path;
        let source = group[0].source;
        let (class, _) = classes[position];
        entries_seen += decoded_occurrence_count(&group);
        let (
            admitted,
            refused_growth,
            kept,
            allocated_slots,
            closure_prefix,
            closure_published_partial,
            provider_prefix,
            partial_keys,
            provider_partial,
        ) = match decision.expect("merge decides every module before building it") {
            AdmissionDecision::Refused { skipped, kind } => {
                refused_module_objects.push((object, skipped.clone(), kind));
                modules_skipped.push(skipped);
                continue;
            }
            AdmissionDecision::Admitted {
                admitted,
                refused_growth,
                kept,
                allocated_slots,
                closure_prefix,
                closure_published_partial,
                provider_prefix,
                partial_keys,
                provider_partial,
            } => (
                admitted,
                refused_growth,
                kept,
                allocated_slots,
                closure_prefix,
                closure_published_partial,
                provider_prefix,
                partial_keys,
                provider_partial,
            ),
        };
        // Part 0: a prefix-admitted closure names its covered templates.
        // The module is admitted (its prefix counts), but calls through the
        // other templates are not observed — a partial gap, never silent.
        // The `closure_prefix` name travels in the reason so JSON carries it;
        // it is appended, so start-anchored `N of M` readers still match.
        if let Some((covered, total)) = closure_prefix {
            let prefix = Skipped {
                subject: path.to_string(),
                reason: format!(
                    "{covered} of {total} template tables attached; calls through the others are not counted (closure_prefix)"
                ),
            };
            refused_module_objects.push((object, prefix.clone(), RefusalKind::ClosurePrefix));
            modules_skipped.push(prefix);
        }
        // An already-loaded unnamed closure admitted published-only
        // names its covered tables when it spilled unpublished
        // templates. The module is admitted (its published tables
        // count), but calls through the other templates — handed out
        // before the capture started — are not observed: a partial
        // gap, never silent. The `closure_published_only` name travels
        // in the reason so JSON carries it; it is appended, so
        // start-anchored `N of M` readers still match, and the shared
        // `template tables attached` phrasing keeps the partial oracles
        // exact.
        if let Some((covered, total)) = closure_published_partial {
            let partial = Skipped {
                subject: path.to_string(),
                reason: format!(
                    "{covered} of {total} template tables attached; calls through the others are not counted (closure_published_only)"
                ),
            };
            refused_module_objects.push((object, partial.clone(), RefusalKind::ClosurePrefix));
            modules_skipped.push(partial);
        }
        // JK-22a: a prefix-admitted provider names its attached endpoints
        // beside its needed endpoints. The module is admitted (its prefix
        // counts), but calls through the other endpoints are not observed —
        // a partial gap, never silent. The reserve clause travels with the
        // record when the module was held out of the reserve, as in a whole
        // refusal; the `provider_prefix` name is appended, like
        // `closure_prefix` above.
        if let Some((attached, needed)) = provider_prefix {
            let mut reason = format!(
                "{attached} of {needed} endpoints attached; calls through the others are not counted"
            );
            if shared && class.leaves_reserve() {
                reason.push_str(&format!(
                    "; {reserve} are reserved for providers with a corroborated function table"
                ));
            }
            reason.push_str(" (provider_prefix)");
            let prefix = Skipped {
                subject: path.to_string(),
                reason,
            };
            refused_module_objects.push((object, prefix.clone(), RefusalKind::ProviderPrefix));
            modules_skipped.push(prefix);
        }
        // Function-level partial: the module is admitted on its most
        // important endpoints, but calls through the others are not
        // observed — a partial gap, never silent. Same reserve clause
        // and appended tag shape as the table prefix above.
        if let Some((attached, needed)) = provider_partial {
            let mut reason = format!(
                "{attached} of {needed} endpoints attached; calls through the others are not counted"
            );
            if shared && class.leaves_reserve() {
                reason.push_str(&format!(
                    "; {reserve} are reserved for providers with a corroborated function table"
                ));
            }
            reason.push_str(" (provider_partial)");
            let partial = Skipped {
                subject: path.to_string(),
                reason,
            };
            refused_module_objects.push((object, partial.clone(), RefusalKind::ProviderPartial));
            modules_skipped.push(partial);
        }
        // Per scan piece, per table index: admitted above. Manifest pieces
        // carry `None` and admit every target.
        let admitted_instance: Vec<Option<Vec<bool>>> = group
            .iter()
            .enumerate()
            .map(|(piece, module)| {
                module.scan_evidence.as_ref().map(|evidence| {
                    evidence
                        .tables
                        .iter()
                        .enumerate()
                        .map(|(index, table)| admitted.contains(&table_key(piece, index, table)))
                        .collect()
                })
            })
            .collect();

        // One object is one module however many sources described it. A manifest
        // corroborating a scanned module must not read as two rivals claiming the same
        // target: that would make every corroborated slot COUNT_ONLY (§4.7) and turn
        // the fallback `--manifest` of §4.12 into a trapdoor.
        let id = ModuleId(modules.len() as u32);
        modules.push(ModuleSummary {
            id,
            object,
            key,
            path: path.to_string(),
            tables: Vec::new(),
            interfaces: 0,
            source,
            corroborated: false,
            skipped: Vec::new(),
            admission_class: Some(class.label()),
        });
        let mut seen_skips = BTreeSet::new();
        let mut seen_tables = Vec::new();
        let mut seen_surfaces = Vec::new();
        let mut group_surfaces = Vec::new();
        let mut group_skips = Vec::new();
        // A refused growth's endpoints no other module attaches, and the kept
        // endpoints this module stays attached through.
        let mut omitted = BTreeSet::new();
        let mut kept_attached = BTreeSet::new();
        for (piece, module) in group.into_iter().enumerate() {
            debug_assert_eq!(
                module.entries_seen,
                module.targets.len() + module.skipped.len()
            );
            for target in &module.targets {
                if let Some(admit) = admitted_instance.get(piece).and_then(|slot| slot.as_ref()) {
                    // Spilled heuristic tables are evidence, never slots. A
                    // scan target naming no admitted table fails closed.
                    let admitted_table = target
                        .table
                        .and_then(|index| admit.get(index).copied())
                        .unwrap_or(false);
                    if !admitted_table {
                        continue;
                    }
                }
                if let Some(chosen) = partial_keys.as_ref() {
                    // Function-level partial: only the chosen subset
                    // builds. Manifest pieces admit whole and never
                    // carry a subset.
                    if module.scan_evidence.is_some() {
                        let target_key = AttachKey {
                            object: target.object,
                            file_offset: target.file_offset,
                        };
                        if !chosen.contains(&target_key) {
                            continue;
                        }
                    }
                }
                if refused_growth.is_some() {
                    let target_key = AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    };
                    if !kept.contains(&target_key) {
                        // Never a new claim, not even on a target another
                        // module attaches: kept endpoints keep their owners.
                        if !positions.contains_key(&(target.object, target.file_offset))
                            && !existing_slots.contains_key(&target_key)
                        {
                            omitted.insert(target_key);
                        }
                        continue;
                    }
                    kept_attached.insert(target_key);
                }
                let position = *positions
                    .entry((target.object, target.file_offset))
                    .or_insert_with(|| {
                        building.push(Building {
                            object: target.object,
                            object_path: target.object_path.to_string(),
                            file_offset: target.file_offset,
                            name_authority: BTreeMap::new(),
                            unproven: BTreeSet::new(),
                            fork_safe: true,
                            module_ids: Vec::new(),
                            standard_layout_evidence: None,
                            confirmed_authority: false,
                            reproven_unfinished: None,
                        });
                        building.len() - 1
                    });
                let slot = &mut building[position];
                // A module reaching one target under two names is aliasing, not module
                // ambiguity, so each module is recorded at most once per slot.
                if !slot.module_ids.contains(&id) {
                    slot.module_ids.push(id);
                }
                for name in std::iter::once(presented_name(target.name_authorized, target.name))
                    .chain(target.aliases.iter().copied())
                {
                    slot.name_authority
                        .entry(name.to_string())
                        .and_modify(|authorized| *authorized |= target.semantic_authorized)
                        .or_insert(target.semantic_authorized);
                }
                if let Some(reason) = target.unproven {
                    slot.unproven.insert(reason);
                }
                slot.fork_safe &= target.fork_safe;
                if target.semantic_authorized && target.standard_layout_evidence.is_none() {
                    slot.confirmed_authority = true;
                }
                if slot.standard_layout_evidence.is_none() {
                    slot.standard_layout_evidence = target.standard_layout_evidence;
                }
                if target.table.is_some() {
                    slot.reproven_unfinished = Some(
                        slot.reproven_unfinished.unwrap_or(true) && target.reproven_unfinished,
                    );
                }
                if let Some(ordinal) = target.ordinal {
                    slot_ordinals
                        .entry(AttachKey {
                            object: target.object,
                            file_offset: target.file_offset,
                        })
                        .or_default()
                        .insert(ordinal);
                }
            }
            let summary = &mut modules[id.0 as usize];
            if summary.source != module.source {
                summary.source = join_source(summary.source, module.source);
            }
            let mut module_tables = Vec::new();
            for table in module.tables {
                let occurrence = module_tables
                    .iter()
                    .filter(|known| *known == &table)
                    .count();
                module_tables.push(table.clone());
                if !seen_tables.iter().any(|(source, known, known_occurrence)| {
                    *source == module.source && known == &table && *known_occurrence == occurrence
                }) {
                    seen_tables.push((module.source, table.clone(), occurrence));
                    summary.tables.push(table);
                }
            }
            // Never summed across sources: the scan and a manifest describing one
            // provider both count *its* interfaces, so adding them reports two where
            // there is one — on exactly the corroborated path this slice is built
            // around. Each source sees a subset (the scan only records an interface
            // whose table it decoded), so the most any one saw is the honest number.
            summary.interfaces = summary.interfaces.max(module.interfaces);
            let mut module_surfaces = Vec::new();
            for surface in module.surfaces {
                let occurrence = module_surfaces
                    .iter()
                    .filter(|known| *known == &surface)
                    .count();
                module_surfaces.push(surface.clone());
                if !seen_surfaces
                    .iter()
                    .any(|(source, known, known_occurrence)| {
                        *source == module.source
                            && known == &surface
                            && *known_occurrence == occurrence
                    })
                {
                    seen_surfaces.push((module.source, surface.clone(), occurrence));
                    group_surfaces.push(surface);
                }
            }
            let mut skip_occurrences = BTreeMap::new();
            for skip in module.skipped {
                let record = (skip.subject.clone(), skip.reason.clone());
                let occurrence = skip_occurrences.entry(record.clone()).or_insert(0usize);
                if seen_skips.insert((module.source, record.0, record.1, *occurrence)) {
                    summary.skipped.push(skip.clone());
                    group_skips.push(skip);
                }
                *occurrence += 1;
            }
        }
        surfaces.extend(group_surfaces);
        skipped.extend(group_skips);
        if let Some(demand) = refused_growth {
            omitted.extend(demand);
            // A zero-demand kept table routes only for preservation: with
            // nothing omitted there is no refusal to record, and the
            // snapshot stays COMPLETE. Non-empty demand always leaves the
            // total non-empty, so explicit refusals are unchanged.
            if !omitted.is_empty() {
                // PA-5 M5: the holder list names what holds the room the
                // growth needed — never the omitted module's own kept
                // endpoints.
                let mut holders_map = holding.clone();
                holders_map.remove(&object);
                let omission = Skipped {
                    subject: path.to_string(),
                    reason: growth_omission_reason(&GrowthOmission {
                        omitted: omitted.len(),
                        capacity,
                        in_use: allocated_slots,
                        retired: retired.saturating_sub(revived_total),
                        kept: kept_attached.len(),
                        policy: admission_policy,
                        holders: &slot_holders(&holders_map, &paths),
                        provider_remedies: class != AdmissionClass::ClosureArray,
                        counter_hint,
                    }),
                };
                refused_module_objects.push((
                    object,
                    omission.clone(),
                    RefusalKind::GrowthOmission,
                ));
                modules_skipped.push(omission);
            }
        }
    }

    let mut standard_layout_slots = BTreeSet::new();
    let mut standard_layout_evidence = BTreeSet::new();
    let mut reproven_unfinished_slots = BTreeSet::new();
    let mut slot_unnamed_reasons = BTreeMap::new();
    let slots: Vec<Slot> = building
        .into_iter()
        .enumerate()
        .map(|(index, mut slot)| {
            // `unknown` is the absence of a name claim, not a rival one: an
            // authorized name (manifest, linked table) always wins over it,
            // so a corroborated slot is never "C_Sign|unknown (aliased)".
            if slot.name_authority.len() > 1 {
                slot.name_authority.remove(UNKNOWN_FUNCTION_NAME);
            }
            let names: Vec<_> = slot.name_authority.keys().cloned().collect();
            // Reasons survive only beside a final `unknown`: an authorized
            // name displaced them together with the unknown claim.
            if names.as_slice() == [UNKNOWN_FUNCTION_NAME] && !slot.unproven.is_empty() {
                slot_unnamed_reasons.insert(
                    AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    },
                    std::mem::take(&mut slot.unproven),
                );
            }
            let semantic_authorized = !admission_policy.forces_count_only()
                && slot.name_authority.values().all(|value| *value);
            let (descriptor_index, semantic_ambiguous) = crate::kinds::descriptor_index(&names);
            let semantics = crate::kinds::DESCRIPTORS[descriptor_index as usize];
            // Counts through a target two modules both publish cannot be attributed
            // to either, so the slot may not carry semantics — it is counted, and the
            // report says it was not attributed.
            let shared = slot.module_ids.len() >= 2;
            if semantic_authorized
                && !shared
                && !slot.confirmed_authority
                && let Some(evidence) = slot.standard_layout_evidence
            {
                standard_layout_slots.insert(index as u32);
                standard_layout_evidence.insert(evidence);
            }
            // Carry permission, never a grant: every claiming scan table
            // re-proved the layout except for finished-ness, and the slot
            // is otherwise unremarkable (unshared, unconfirmed).
            if !shared && !slot.confirmed_authority && slot.reproven_unfinished == Some(true) {
                reproven_unfinished_slots.insert(index as u32);
            }
            Slot {
                index: index as u32,
                descriptor_index: if shared || !semantic_authorized {
                    0
                } else {
                    descriptor_index
                },
                object: slot.object,
                object_path: slot.object_path,
                file_offset: slot.file_offset,
                aliased: names.len() >= 2,
                names,
                semantics: if shared || !semantic_authorized {
                    SlotSemantics::COUNT_ONLY
                } else {
                    semantics
                },
                semantic_authorized,
                semantic_ambiguous: semantic_ambiguous || shared,
                fork_safe: slot.fork_safe,
                module_ids: slot.module_ids,
            }
        })
        .collect();
    let mut plan = AttachPlan::from_slots_with_policy(slots, admission_policy)
        .expect("merge enforces its immutable admission policy");
    plan.slot_ordinals = slot_ordinals;
    plan.slot_unnamed_reasons = slot_unnamed_reasons;
    plan.modules = modules;
    plan.uncorroborated_candidates = uncorroborated_candidates;
    plan.skipped = skipped;
    plan.modules_skipped = modules_skipped;
    plan.refused_module_objects = refused_module_objects;
    plan.entries_seen = entries_seen;
    plan.surfaces = surfaces;
    plan.vendor_interfaces = vendor_interfaces;
    plan.interface_list = interface_list;
    plan.admission_scope = admission_scope;
    plan.counter_hint = counter_hint;
    plan.first_plan_objects = match allocated.first_plan {
        Some(first) => first.clone(),
        None => paths.keys().copied().collect(),
    };
    plan.first_plan_had_provider = first_plan_had_provider;
    plan.standard_layout_slots = standard_layout_slots;
    plan.standard_layout_evidence = standard_layout_evidence;
    plan.reproven_unfinished_slots = reproven_unfinished_slots;
    // Only tickets whose returning key actually built a slot are applied at
    // extend; a ticket whose table spilled stays an unused claim.
    plan.reclaimed = reclaimed
        .into_iter()
        .filter(|(key, _)| positions.contains_key(&(key.object, key.file_offset)))
        .collect();
    plan
}

/// Merges every reconciled scanned module into one plan over a single slot space.
pub fn build_from_reconciled_modules(modules: &[ReconciledModule]) -> AttachPlan {
    merge(
        modules.iter().map(lower_scanned).collect(),
        0,
        "absent".into(),
        &BTreeMap::new(),
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    )
}

/// Every module discovery found — scanned and manifest-supplied — merged into one
/// plan over the single slot space the eBPF side has. Both sources lower into
/// `Discovered`, so a target both describe becomes one slot rather than two probes
/// on one address (spec §4.12's union).
pub fn build_from_sources(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
) -> AttachPlan {
    build_from_sources_broad(scanned, manifests, pinned, false)
}

/// Task 1.6 experiment: `broad_admit` lifts the per-object heuristic cap
/// and refuses a module whole unless every validated table fits. Only the
/// engine's broad pass sets this; every other caller keeps `false`.
pub fn build_from_sources_broad(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    broad_admit: bool,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        &[],
        pinned,
        broad_admit,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    )
}

/// Builds the initial detailed plan of a capture under `admission_scope`,
/// which every live rebuild of it keeps. `broad_admit` is the Task 1.6
/// experiment, as for [`build_from_sources_broad`]. `counter_hint` names
/// `--counter-mode counts` in provider-refusal reasons; only the engine's
/// metrics-capture pass sets this, every other caller keeps `false`.
pub fn build_from_sources_scoped(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    broad_admit: bool,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    build_from_sources_scoped_with_prearm(
        scanned,
        manifests,
        &[],
        pinned,
        broad_admit,
        admission_scope,
        counter_hint,
    )
}

/// [`build_from_sources_scoped`] plus resolved `--prearm-module` pieces
/// (packet 6.13). Pre-arm pieces lower like manifest pieces under the
/// unchanged admission caps; an empty slice builds exactly the old plan.
pub fn build_from_sources_scoped_with_prearm(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    pinned: &PinnedObjects,
    broad_admit: bool,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        prearm,
        pinned,
        broad_admit,
        AdmissionPolicy::detailed(),
        admission_scope,
        counter_hint,
    )
}

/// Builds an initial plan under an explicit immutable admission policy.
/// Inventory callers do not depend on the detailed-mode broad-admit experiment.
pub fn build_from_sources_for_policy(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    admission_policy: AdmissionPolicy,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        &[],
        pinned,
        false,
        admission_policy,
        AdmissionScope::Named,
        false,
    )
}

/// Builds an initial plan under an explicit immutable admission policy and
/// admission scope. The `inspect --system` catalog lowers Detailed and the
/// inventory catalog lowers Inventory through this one entry point, so the
/// two differ only in the policy they pass.
pub fn build_from_sources_for_policy_scoped(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        &[],
        pinned,
        false,
        admission_policy,
        admission_scope,
        false,
    )
}

/// [`build_from_sources_for_policy_scoped`] plus resolved `--prearm-module`
/// pieces: the inventory lane lowers proved pre-arm offsets under its own
/// policy through the same merge, so admission caps and the
/// count-only-unless-manifest-authorized rule are unchanged. An empty slice
/// builds exactly the old plan.
pub fn build_from_sources_for_policy_scoped_with_prearm(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    pinned: &PinnedObjects,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        prearm,
        pinned,
        false,
        admission_policy,
        admission_scope,
        false,
    )
}

/// [`build_from_sources_scoped_with_prearm`] under an explicit immutable
/// admission policy: the capture engine lowers its host-sized Detailed
/// ceiling through this one entry point, so admission caps and the
/// count-only-unless-manifest-authorized rule are unchanged. An empty
/// prearm slice with [`AdmissionPolicy::detailed`] builds exactly the old plan.
#[allow(clippy::too_many_arguments)]
pub fn build_from_sources_for_policy_scoped_with_prearm_and_flags(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    pinned: &PinnedObjects,
    broad_admit: bool,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        prearm,
        pinned,
        broad_admit,
        admission_policy,
        admission_scope,
        counter_hint,
    )
}

/// Builds the initial Detailed/Named plan for the no-manifest
/// semantic subset (DEMO-4): scanned pieces lower with scan
/// authorization, manifest pieces keep their own authority. Used
/// only by the scan subset mint; broad/capture plans grant the same
/// standard-layout legs (interface linkage, sole-complete table,
/// typed-getter export) while the live-return leg stays subset-only.
pub(crate) fn build_from_sources_scan_authorized(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
) -> AttachPlan {
    let (mut pinned_id, mut compatible) = pinned_manifest_lookups(pinned);
    let mut discovered: Vec<Discovered<'_>> = scanned
        .iter()
        .map(|module| lower_scanned_with(module, true))
        .collect();
    let mut orphaned = Vec::new();
    for manifest in manifests {
        let (module, skipped) = lower_manifest(manifest, &mut pinned_id, &mut compatible);
        discovered.extend(module);
        orphaned.extend(skipped);
    }
    let mut plan = merge(
        discovered,
        manifests.iter().map(|m| m.vendor_interfaces.len()).sum(),
        manifests.first().map_or_else(
            || "absent".to_string(),
            |m| acquisition_label(&m.interface_list),
        ),
        &BTreeMap::new(),
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    );
    plan.skipped.extend(orphaned);
    plan.note_object_identities(pinned);
    plan
}

/// Complete target requirements before table/slot admission. These are negative
/// completeness and ambiguity facts, never permission to read arguments.
pub(crate) struct SemanticSourceClaims {
    pub(crate) providers: BTreeMap<PinnedObjectId, BTreeSet<AttachKey>>,
    pub(crate) degraded: BTreeSet<AttachKey>,
    pub(crate) incomplete: BTreeSet<PinnedObjectId>,
}

pub(crate) fn semantic_source_claims(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
) -> SemanticSourceClaims {
    semantic_source_claims_with(scanned, manifests, pinned, false)
}

/// [`semantic_source_claims`] for the no-manifest scan subset:
/// scanned pieces lower with scan authorization, so a key is
/// degraded only for the same rival/ambiguity reasons as a
/// manifest key — never merely for being scan-discovered.
pub(crate) fn semantic_source_claims_scan_authorized(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
) -> SemanticSourceClaims {
    semantic_source_claims_with(scanned, manifests, pinned, true)
}

fn semantic_source_claims_with(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    scan_authorized: bool,
) -> SemanticSourceClaims {
    let affecting = |name: &str| {
        crate::kinds::descriptor(name)
            .is_none_or(|descriptor| descriptor != SlotSemantics::COUNT_ONLY)
    };
    let mut incomplete: BTreeSet<_> = scanned
        .iter()
        .filter(|module| {
            // The same witness `lower_scanned` publishes by, so semantic
            // completeness and the reported walk never disagree about one
            // table.
            let exports = ObjectExports {
                object: module.scanned.key,
                symbols: &module.exports,
                getter_present: module.getter_present,
                witness_fault: module.witness_fault,
            };
            module
                .scanned
                .tables
                .iter()
                .enumerate()
                .any(|(index, table)| {
                    let walk = published_walk(
                        index,
                        &module.scanned.tables,
                        &module.scanned.interfaces,
                        &exports,
                    );
                    walk != "full" || table.unpinned.iter().any(|entry| affecting(&entry.subject))
                })
        })
        .map(|module| module.object)
        .collect();
    let mut pieces: Vec<_> = scanned
        .iter()
        .map(|module| lower_scanned_with(module, scan_authorized))
        .collect();
    let mut selection_claims = Vec::new();
    for manifest in manifests {
        let (piece, _) = lower_manifest(
            manifest,
            |key, path| pinned.id_for_manifest(key, path),
            // A retained target rejected by ordinary ABI admission still
            // belongs to the complete demand; omitting it cannot certify a prefix.
            |_, _| true,
        );
        if let Some(piece) = &piece {
            if manifest.surfaces.iter().any(|surface| {
                (matches!(surface.acquisition, Acquisition::Ok)
                    && !crate::manifest_input::surface_function_inventory_complete(surface))
                    || surface.functions.iter().any(|function| {
                        affecting(&function.name)
                            && !matches!(
                                function.resolution,
                                Resolution::Resolved { .. } | Resolution::NullPointer
                            )
                    })
            }) {
                // Only typed null/absent entries prove optional absence.
                // A successfully acquired undecoded table is incomplete;
                // diagnostic strings cannot stand in for either fact.
                incomplete.insert(piece.object);
            }
            if manifest.selection_evidence.tables.iter().any(|table| {
                crate::manifest_input::selection_table_inventory_incomplete(
                    &manifest.selection_evidence,
                    table,
                )
            }) {
                incomplete.insert(piece.object);
            }
            for (table_id, targets) in
                crate::discovery::engine::manifest_selection_targets(manifest, pinned)
            {
                if manifest
                    .selection_evidence
                    .tables
                    .iter()
                    .find(|table| table.id == table_id)
                    .is_some_and(|table| {
                        table
                            .functions
                            .iter()
                            .filter(|function| {
                                matches!(function.resolution, Resolution::Resolved { .. })
                            })
                            .count()
                            != targets.len()
                    })
                {
                    incomplete.insert(piece.object);
                }
                selection_claims.extend(targets.into_iter().map(|target| (piece.object, target)));
            }
        }
        pieces.extend(piece);
    }
    let mut providers = BTreeMap::<_, BTreeSet<_>>::new();
    let mut owners = BTreeMap::<_, BTreeSet<_>>::new();
    let mut names = BTreeMap::<_, BTreeMap<String, bool>>::new();
    for piece in pieces {
        for target in piece.targets {
            let key = AttachKey {
                object: target.object,
                file_offset: target.file_offset,
            };
            providers.entry(piece.object).or_default().insert(key);
            owners.entry(key).or_default().insert(piece.object);
            let claims = names.entry(key).or_default();
            for name in std::iter::once(presented_name(target.name_authorized, target.name))
                .chain(target.aliases)
            {
                claims
                    .entry(name.to_owned())
                    .and_modify(|attested| *attested |= target.semantic_authorized)
                    .or_insert(target.semantic_authorized);
            }
        }
    }
    let mut selection_keys = BTreeSet::new();
    for (provider, target) in selection_claims {
        let key = AttachKey {
            object: target.object,
            file_offset: target.file_offset,
        };
        providers.entry(provider).or_default().insert(key);
        owners.entry(key).or_default().insert(provider);
        names
            .entry(key)
            .or_default()
            .entry(target.name.to_owned())
            .or_insert(false);
        // Selection-only input grants no semantic authority, even when a
        // target also has a trusted name. Keep that negative claim before
        // provider selection/admission can hide it.
        selection_keys.insert(key);
    }
    let degraded = names
        .into_iter()
        .filter_map(|(key, mut names)| {
            if names.len() > 1 {
                names.remove(UNKNOWN_FUNCTION_NAME);
            }
            let labels = names.keys().cloned().collect::<Vec<_>>();
            (selection_keys.contains(&key)
                || owners[&key].len() > 1
                || names.values().any(|attested| !attested)
                || crate::kinds::descriptor_index(&labels).1)
                .then_some(key)
        })
        .collect();
    SemanticSourceClaims {
        providers,
        degraded,
        incomplete,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_from_sources_with_policy(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    pinned: &PinnedObjects,
    broad_admit: bool,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    let (pinned_id, compatible) = pinned_manifest_lookups(pinned);
    let mut plan = build_from_sources_with(
        scanned,
        manifests,
        prearm,
        pinned_id,
        compatible,
        Some(pinned),
        None,
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        broad_admit,
        admission_policy,
        admission_scope,
        counter_hint,
    );
    plan.note_object_identities(pinned);
    plan
}

/// Historical allocations, their still-active subset, and its current owners
/// travel together. Retired slots count against capacity even though they are
/// absent from `active`.
struct ExistingAllocation<'a> {
    slots: usize,
    active: &'a BTreeMap<AttachKey, usize>,
    /// Absence-retired targets cleared for same-target revival this
    /// rebuild (see [`AttachPlan::revivable`): they reoccupy their old
    /// positions at extend, so merge charges them no new slot. Cross-ID
    /// same-file reclaim (slot reclaim) also reads this: a new pin for the
    /// same file reuses a revivable retired index with the same file
    /// offset and path, so short-lived churn stops burning fresh slots.
    revivable: &'a BTreeMap<AttachKey, RetiredPositions>,
    /// Exact target -> retired generations, for the same reclaim memory.
    retired_keys: &'a BTreeMap<AttachKey, RetiredPositions>,
    /// Retired positions, for the same reclaim memory.
    retired_slots: &'a BTreeSet<usize>,
    /// Allocated slots by index, for cross-ID reclaim path comparison
    /// (old retired index path vs new target path). Empty for an initial
    /// build; borrowed from the prior plan for a rebuild.
    prior_slots: &'a [Slot],
    /// Recorded identities of the prior plan's objects: cross-ID reclaim
    /// requires a positive match against the returning object.
    prior_identities: &'a BTreeMap<PinnedObjectId, TargetObject>,
    /// `active`, under the object of each module that currently owns a
    /// target: a module listed here is already admitted (G-03).
    owned: &'a BTreeMap<PinnedObjectId, BTreeSet<AttachKey>>,
    /// Objects in the capture's first plan input (`None` for an initial
    /// build, whose input IS the first plan). A closure array gets its
    /// heuristic prefix only when its object is here (PA-5 C1).
    first_plan: Option<&'a BTreeSet<PinnedObjectId>>,
    /// Whether the capture's first plan admitted a non-closure provider
    /// onto a slot (PA-9/C1). Read only when `first_plan` is `Some`; an
    /// initial build sets it as its providers are admitted instead.
    first_plan_had_provider: bool,
}

/// The standard manifest lookups over live pins: manifest keys resolve to
/// pinned objects, and a retained target is admitted only under the
/// provider's own ABI. Shared by the build paths and the conservative plan
/// cursor so manifest keys cannot resolve differently between them.
fn pinned_manifest_lookups(
    pinned: &PinnedObjects,
) -> (
    impl FnMut(ObjectKey, &str) -> Option<PinnedObjectId> + '_,
    impl FnMut(PinnedObjectId, PinnedObjectId) -> bool + '_,
) {
    (
        |key, path| pinned.id_for_manifest(key, path),
        |provider, target| {
            matches!(
                (pinned.abi_for(provider), pinned.abi_for(target)),
                (Some(provider), Some(target)) if provider == target
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn build_from_sources_with(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    mut pinned_id: impl FnMut(ObjectKey, &str) -> Option<PinnedObjectId>,
    mut compatible: impl FnMut(PinnedObjectId, PinnedObjectId) -> bool,
    pinned: Option<&PinnedObjects>,
    new_identities: Option<&BTreeMap<PinnedObjectId, TargetObject>>,
    allocated: ExistingAllocation<'_>,
    broad_admit: bool,
    admission_policy: AdmissionPolicy,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    let mut discovered: Vec<Discovered<'_>> = scanned.iter().map(lower_scanned).collect();
    let mut orphaned = Vec::new();
    for manifest in manifests {
        let (module, skipped) = lower_manifest(manifest, &mut pinned_id, &mut compatible);
        discovered.extend(module);
        orphaned.extend(skipped);
    }
    // Pre-arm pieces arrive resolved against the current pin set (the
    // engine resolves fresh before each build, so a retired object simply
    // has no piece here).
    discovered.extend(prearm.iter().map(lower_prearm));
    // Identities of the objects this rebuild names, from the pins in hand
    // (or an explicit test injection). Merge needs them for the fail-closed
    // cross-ID reclaim predicate; the plan records them after the build.
    let new_identities: BTreeMap<PinnedObjectId, TargetObject> =
        if let Some(identities) = new_identities {
            identities.clone()
        } else {
            let mut identities = BTreeMap::new();
            if let Some(pinned) = pinned {
                for module in &discovered {
                    for object in std::iter::once(module.object)
                        .chain(module.targets.iter().map(|target| target.object))
                    {
                        if identities.contains_key(&object) {
                            continue;
                        }
                        if let Some(summary) = pinned.summary(object) {
                            identities.insert(object, target_object_from_summary(&summary));
                        }
                    }
                }
            }
            identities
        };
    // The scan never calls the provider, so it contributes no C_GetInterfaceList
    // enumeration and leaves nothing present-but-undecoded: every interface it
    // records names a table it decoded. Only a manifest can report either.
    let mut plan = merge(
        discovered,
        manifests.iter().map(|m| m.vendor_interfaces.len()).sum(),
        manifests.first().map_or_else(
            || "absent".to_string(),
            |m| acquisition_label(&m.interface_list),
        ),
        &new_identities,
        allocated,
        broad_admit,
        admission_policy,
        admission_scope,
        counter_hint,
    );
    plan.skipped.extend(orphaned);
    plan
}

#[cfg(test)]
fn build_from_test_sources(scanned: &[ReconciledModule], manifests: &[Manifest]) -> AttachPlan {
    build_from_test_sources_with_policy(scanned, manifests, AdmissionPolicy::detailed())
}

#[cfg(test)]
fn build_from_test_sources_with_policy(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    admission_policy: AdmissionPolicy,
) -> AttachPlan {
    build_from_sources_with(
        scanned,
        manifests,
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        None,
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        admission_policy,
        AdmissionScope::Named,
        false,
    )
}

/// Mislabel guard: an unlinked heuristic table's ordinal label is a positional
/// guess — its slots are named `unknown`, never e.g. `C_Sign`. Only
/// linkage-or-manifest authorization presents PKCS#11 names. Admission is
/// untouched: linkage is preferred, never gated.
fn presented_name(authorized: bool, name: &str) -> &str {
    if authorized {
        name
    } else {
        UNKNOWN_FUNCTION_NAME
    }
}

/// The lowered target rows of one scanned table: each decoded entry with the
/// object it attaches into. Shared by [`lower_scanned`] and the conservative
/// plan cursor, so the cursor's live-key set is enumerated by the same row
/// function merge uses and cannot drift from it.
fn scanned_table_rows(
    module: &ReconciledModule,
    table: usize,
) -> impl Iterator<Item = (&ScannedEntry, PinnedObjectId)> + '_ {
    module.scanned.tables[table]
        .entries
        .iter()
        .zip(module.entry_objects[table].iter().copied())
}

fn lower_scanned(module: &ReconciledModule) -> Discovered<'_> {
    lower_scanned_with(module, false)
}

/// The 2.x key-operation entries a sole-complete-table grant requires
/// non-NULL and in own code: every 2.x function with an object-capture
/// descriptor (the decoder's read set). Pinned by test against
/// `kinds::object_descriptor` over `FUNCTION_LIST_FIELDS`.
const SOLE_COMPLETE_REQUIRED_2X: [&str; 20] = [
    "C_CreateObject",
    "C_CopyObject",
    "C_DestroyObject",
    "C_GetObjectSize",
    "C_GetAttributeValue",
    "C_SetAttributeValue",
    "C_FindObjects",
    "C_EncryptInit",
    "C_DecryptInit",
    "C_DigestKey",
    "C_SignInit",
    "C_SignRecoverInit",
    "C_VerifyInit",
    "C_VerifyRecoverInit",
    "C_GenerateKey",
    "C_GenerateKeyPair",
    "C_WrapKey",
    "C_UnwrapKey",
    "C_DeriveKey",
    "C_SetOperationState",
];

/// Standard-layout shape (controller ruling 2026-11-11 clause 1): the
/// table's version field is 2.x/3.x and its decoded slot count matches
/// that version's standard layout (2.x = 68, 3.0/3.1 = 92, 3.2+ = 104),
/// or it is the proven 68-slot legacy prefix of a 3.x table whose wider
/// layouts were refuted (`extension_impossible`).
fn standard_layout_shape(table: &ScannedTable) -> bool {
    let expected = match table.version {
        (2, _) => 68,
        (3, 0 | 1) => 92,
        (3, _) => 104,
        _ => return false,
    };
    table.decoded_slot_count() == expected
        || (table.version.0 == 3 && table.extension_impossible && table.decoded_slot_count() == 68)
}

/// The ruling's common prerequisites (controller ruling 2026-11-11
/// clause 1) that every standard-layout admission leg must satisfy:
/// the version/count shape holds, every retained entry points
/// into the provider's own object, and no non-NULL slot was moved
/// aside unpinned — clause 1 constrains every non-NULL slot, so an
/// unusable or unreconciled target the retained-entry proof never
/// covered refuses the whole table. The sole-complete and
/// getter-export legs re-prove this core inside their stricter
/// predicates; the interface-linkage and live-return legs prove it
/// here, so no leg can grant argument-read authority on linkage
/// or return evidence alone. A refusal keeps the usable
/// observations count-only; NULL holes stay admissible.
///
/// Amendment 22:45 2026-11-11: one exemption — a
/// `C_GetFunctionList`/`C_GetInterface`/`C_GetInterfaceList` entry
/// resolving outside the provider's own object keeps the proof.
/// Both bind paths refuse a cross-object forward the pinned
/// target's own `.dynsym` does not define at that exact offset
/// (see `forwarded_bootstrap_verified`), so a binder-kept forward
/// was resolved by name: ordinary linker interposition when a
/// provider loads first and globally visible (p11-kit-proxy loads
/// `libp11-kit.so` first). The exempted slots are getter
/// descriptors, so they stay count-only and never read arguments;
/// only proven own-object slots gain authority. Any other foreign
/// entry, or a wrong-offset forward (bind moves it to `unpinned`,
/// which refuses above), still refuses the whole table.
///
/// B5 2026-11-12: the exemption checks the binder's per-entry
/// `forward_verified` proof, not just the getter name. A retained
/// cross-object getter the binder never verified — a module
/// produced on a path that bypassed bind verification — refuses,
/// exactly as before the exemption.
fn standard_layout_core(module: &ReconciledModule, index: usize) -> bool {
    let scanned = &module.scanned;
    let table = &scanned.tables[index];
    if !standard_layout_shape(table) || !table.unpinned.is_empty() {
        return false;
    }
    let Some(objects) = module.entry_objects.get(index) else {
        return false;
    };
    let Some(verified) = module.forward_verified.get(index) else {
        return false;
    };
    objects.len() == table.entries.len()
        && verified.len() == table.entries.len()
        && table
            .entries
            .iter()
            .zip(objects.iter())
            .zip(verified.iter())
            .all(|((entry, object), verified)| {
                (entry.object == scanned.key && *object == module.object)
                    || (entry.object != scanned.key && forwardable_getter(entry.name) && *verified)
            })
}

/// Typed-getter-export leg (controller ruling 2026-11-11 clause 1): the
/// sole-complete leg generalized past 68 slots and past the 2.x getter
/// exclusion. The provider exports `C_GetFunctionList` or
/// `C_GetInterface`, the one scanned table's version matches its
/// standard slot count on a full walk, every retained entry is in the
/// provider's own object and agrees per-ordinal with its exports, and
/// the same ambient guards as the sole leg hold (finished scan, no
/// vendor interface claim, no witness fault, not double-loaded,
/// required key-operation entries present). Multi-static-table
/// providers reach authority through interface linkage, not this leg;
/// live siblings are observations, not rivals.
fn getter_export_authorized(
    module: &ReconciledModule,
    index: usize,
    exports: &ObjectExports<'_>,
    score: &TableEvidenceScore,
    scan_finished: bool,
) -> bool {
    let scanned = &module.scanned;
    // Live tables are runtime observations, never scan rivals: the leg
    // needs exactly one static table, and the candidate must be that
    // table. A live sibling confirms rather than disputes; the live
    // table itself grants only through the live-return leg, never here.
    let mut static_tables = scanned
        .tables
        .iter()
        .enumerate()
        .filter(|(_, table)| !table.live_return);
    let Some((position, _)) = static_tables.next() else {
        return false;
    };
    if static_tables.next().is_some() || index != position || !scan_finished {
        return false;
    }
    if scanned
        .interfaces
        .iter()
        .any(|interface| interface.table == Some(index) && interface.name_class != "exact_standard")
    {
        return false;
    }
    let table = &scanned.tables[index];
    if published_walk(index, &scanned.tables, &scanned.interfaces, exports) != "full" {
        return false;
    }
    // The clause-1 core, re-proven inside this stricter predicate so
    // the verified-forward exemption lives in exactly one place.
    if module.witness_fault || !standard_layout_core(module, index) {
        return false;
    }
    // A 3.x getter beside a 2.x table refutes the legacy-prefix reading
    // (a wider table may be reachable through it); beside a full 3.x
    // table the table's own extent answers that concern.
    if module.getter_present && table.version.0 == 2 {
        return false;
    }
    let present: BTreeSet<&str> = table.entries.iter().map(|entry| entry.name).collect();
    if !SOLE_COMPLETE_REQUIRED_2X
        .iter()
        .all(|name| present.contains(name))
    {
        return false;
    }
    if !module
        .exports
        .iter()
        .any(|(name, _)| name == "C_GetFunctionList" || name == "C_GetInterface")
    {
        return false;
    }
    if scanned.double_loaded || scanned.same_file_loads != 1 {
        return false;
    }
    score.exports
}

/// Sole-complete-table scan authority (no-manifest key operations):
/// a single static 2.x table with no static rival proves the table a
/// caller reaches without interface linkage. All five legs hold or
/// nothing grants; anything else stays refused. Leg (a) needs a
/// finished tables scan: a truncated scan that found one table proves
/// nothing about a second it never reached. Live siblings are not
/// rivals (the observed return confirms); the live table itself grants
/// only through the live-return leg.
fn sole_complete_table_authorized(
    module: &ReconciledModule,
    index: usize,
    exports: &ObjectExports<'_>,
    scan_finished: bool,
) -> bool {
    let scanned = &module.scanned;
    // Live tables are runtime observations, never scan rivals: the leg
    // needs exactly one static table, and the candidate must be that
    // table. A live sibling confirms rather than disputes; the live
    // table itself grants only through the live-return leg, never here.
    let mut static_tables = scanned
        .tables
        .iter()
        .enumerate()
        .filter(|(_, table)| !table.live_return);
    let Some((position, _)) = static_tables.next() else {
        return false;
    };
    if static_tables.next().is_some() || index != position {
        return false;
    }
    if !scan_finished {
        return false;
    }
    if scanned
        .interfaces
        .iter()
        .any(|interface| interface.table == Some(index) && interface.name_class != "exact_standard")
    {
        return false;
    }
    let table = &scanned.tables[index];
    if published_walk(index, &scanned.tables, &scanned.interfaces, exports) != "full" {
        return false;
    }
    if table.decoded_slot_count() != 68 {
        return false;
    }
    // The 3.x leg is sound: `extension_impossible` proves the full declared
    // extent was readable with the first structural failure in 68..92,
    // refuting the 92/104-wide layouts, so the 68-slot legacy prefix is the
    // complete reachable surface (see `proven_complete_legacy_prefix`).
    if !(table.version.0 == 2 || (table.version.0 == 3 && table.extension_impossible)) {
        return false;
    }
    if module.getter_present || module.witness_fault {
        return false;
    }
    // The clause-1 core, re-proven inside this stricter predicate so
    // the verified-forward exemption lives in exactly one place. The
    // 68-slot shape above implies the core's shape check.
    if !standard_layout_core(module, index) {
        return false;
    }
    let present: BTreeSet<&str> = table.entries.iter().map(|entry| entry.name).collect();
    if !SOLE_COMPLETE_REQUIRED_2X
        .iter()
        .all(|name| present.contains(name))
    {
        return false;
    }
    if !module
        .exports
        .iter()
        .any(|(name, _)| name == "C_GetFunctionList")
    {
        return false;
    }
    if scanned.double_loaded || scanned.same_file_loads != 1 {
        return false;
    }
    // No unresolved-lookalike count is needed here: (a) above already
    // requires exactly one static table, and a closure array needs more
    // than `MAX_TABLES_PER_OBJECT` unresolved tables, so any second
    // static candidate — exports-only or otherwise — refuses at the (a)
    // gate. Live siblings are observations, not candidates.
    true
}

/// Scan lowering with standard-layout semantic authority (owner
/// 2026-11-11: no manifest needed for standard providers): targets of
/// name-authorized tables whose standard layout is proven by scan-time
/// evidence the observer already has — exact interface linkage (the
/// provider's own "PKCS 11" static data names this table), the
/// sole-complete-table leg (KO-SOLE), a typed-getter export with full
/// per-ordinal export agreement, or an observed typed-getter return —
/// carry semantic authority in every lowering, so profile/trace
/// attribute mechanism ids without --manifest. A stale manifest's
/// fallback proof lends names only, never semantics (controller
/// 2026-11-12 05:25). The
/// live-return leg runs in every lowering: the subset takes any
/// core-passing return (heap-first tables), while the main plan only
/// takes a return that confirms the provider's own exports per-ordinal.
/// A late return cannot upgrade a frozen attached slot, but denying a
/// confirming return after the scan legs granted downgrades attached
/// semantic slots to count-only, churning every capture with an observed
/// return through a detach+reattach static episode. Exact exports
/// agreement stays names-only here; the per-ordinal exports leg is a
/// follow-up. Unknown or vendor-shifted tables stay count-only.
fn lower_scanned_with(module: &ReconciledModule, scan_authorized: bool) -> Discovered<'_> {
    let scanned = &module.scanned;
    // The module object's own `.dynsym`: the export-linkage witness for
    // every table this module published.
    let exports = ObjectExports {
        object: scanned.key,
        symbols: &module.exports,
        getter_present: module.getter_present,
        witness_fault: module.witness_fault,
    };
    let mut tables = Vec::new();
    let mut surfaces = Vec::new();
    let mut targets = Vec::new();
    let mut skipped = Vec::new();
    let mut entries_seen = 0usize;
    for (index, table) in scanned.tables.iter().enumerate() {
        // CKF_INTERFACE_FORK_SAFE is bit 0. A table no standard interface exposes
        // is never assumed fork-safe.
        let fork_safe = scanned.interfaces.iter().any(|interface| {
            interface.table == Some(index)
                && interface.name_class == "exact_standard"
                && interface.flags & 1 != 0
        });
        // Every record the scan decoded, including the ones no probe can reach:
        // "seen" must not shrink because a target turned out to be unusable,
        // or `slots` vs `table_entries` stops reading as attached vs seen.
        let published = table.entries.len() + table.null_entries.len() + table.unpinned.len();
        entries_seen += published;
        // Same score inputs `merge` admits by, so provenance, the heuristic
        // cap, and name authorization can never disagree about one table.
        let score = table_evidence_score(
            index,
            &scanned.tables,
            &scanned.interfaces,
            &[],
            &[],
            &exports,
        );
        let authorized = table_name_authorized(&score);
        // Semantic eligibility is name authorization with the manifest
        // contribution removed (controller ruling 2026-11-12 05:25): a
        // stale fallback proof lends names only, so a granting arm
        // additionally needs independent publication evidence —
        // linkage, a live return, or full export agreement. The sole
        // leg proves layout from scan structure alone, so without this
        // gate a stale-backed exports-disagreeing replacement would
        // authorize 68/68 semantic slots while the same replacement
        // without stale support stays count-only.
        let semantic_eligible = table_name_authorized(&TableEvidenceScore {
            manifest: false,
            ..score
        });
        // Argument-read (semantic) authority from a scan needs the
        // table's standard layout proven by scan-time evidence
        // (controller ruling 2026-11-11 clause 1): the version field
        // matches the decoded slot count and every retained entry
        // points into the provider's own object, plus at least one of
        // exact "PKCS 11" interface linkage, the sole-complete-table
        // leg, a typed-getter export with full per-ordinal export
        // agreement (the table reached through the provider's own
        // exports), or an observed typed-getter return (the main plan
        // additionally requires per-ordinal export confirmation; the
        // subset takes heap-first returns). A stale manifest's
        // fallback proof (`manifest_supported`, the only source of
        // `score.manifest` here — every caller passes empty manifest
        // offsets) lends NAME authority so the proof completes in the
        // plan, but never semantic authority: the stale manifest's
        // entries are outdated by definition, so no slot may be
        // authorized because of them (controller ruling 2026-11-12
        // 05:25). A replacement that proves the standard layout from
        // its OWN scan evidence keeps exactly the authority it would
        // have with no manifest at all.
        // Unknown or vendor-shifted tables stay count-only: no
        // argument is ever read through an unproven slot.
        // Every leg is gated once by the clause-1 core
        // (`standard_layout_core`: version-consistent slot count,
        // every retained entry in the provider's own object, and no
        // unpinned non-NULL slot), hoisted into the first condition
        // below so no present or future leg can grant authority on
        // its evidence alone; the sole-complete and getter-export
        // predicates additionally re-prove it inside their stricter
        // checks. The getter-export leg generalizes the sole leg
        // past 68 slots under the same ambient guards (see
        // `getter_export_authorized`).
        // The static legs read finished-ness from the parameter so the
        // re-proof below can reuse what they would grant on a finished
        // scan; the grant itself additionally requires the real flag, so
        // an unfinished scan grants nothing here.
        let scan_finished = scanned.tables_scan_finished;
        let sole_proven = sole_complete_table_authorized(module, index, &exports, true);
        let getter_proven = getter_export_authorized(module, index, &exports, &score, true);
        let standard_layout_evidence = if !semantic_eligible || !standard_layout_core(module, index)
        {
            None
        } else if score.linked {
            Some("interface linkage")
        } else if scan_finished && sole_proven {
            Some("sole complete table")
        } else if scan_finished && getter_proven {
            Some("typed getter export")
        } else if score.live_return && (scan_authorized || score.exports) {
            // The subset takes any core-passing return (heap-first
            // tables); the main plan only takes a return that
            // confirms the provider's own exports per-ordinal — the
            // observed table a caller reaches. Denying a confirming
            // return after the scan legs granted churns the capture
            // through a detach+reattach static episode, while a
            // non-confirming (heap-novel, forged-name) return keeps
            // no layout proof and stays count-only.
            Some("typed getter return")
        } else {
            None
        };
        // Re-proof, not a grant: no leg granted, the scan is unfinished,
        // and a static leg would grant this same table on a finished
        // scan. `extend_exact_prepared` may carry a verified basis across
        // exactly this transient; forged, rivaled or otherwise unproven
        // tables fail the assumed-finished legs and stay refused.
        // Carry permission passes the same manifest-free eligibility
        // test as every grant (ruling 05:25): a stale fallback lends
        // names only, so a stale-backed disagreeing replacement re-proves
        // nothing and the merge still replaces into count-only.
        let reproven_unfinished = semantic_eligible
            && standard_layout_evidence.is_none()
            && !scan_finished
            && (sole_proven || getter_proven);
        let scan_semantic = semantic_eligible && standard_layout_evidence.is_some();
        tables.push(TableSummary {
            version: table.version,
            entries: table.entries.len(),
            source: "scan",
            file_offset: table.file_offset,
            linkage: table_linkage(&score),
            exports_agreeing: Some(export_agreement(table, &exports).agreeing),
        });
        // A 68-slot prefix proven to be the complete reachable surface
        // reports a full walk: every function a conforming caller can
        // reach was walked. The source still names the declared 3.x
        // version, so the mislabelling quirk stays visible. A table an
        // interface record links keeps the raw decoder walk: one table
        // never publishes both `full` and `known_prefix`.
        let walk = published_walk(index, &scanned.tables, &scanned.interfaces, &exports);
        surfaces.push(SurfaceSummary {
            source: format!(
                "{} table {}.{}",
                scanned.path, table.version.0, table.version.1
            ),
            walk: walk.to_string(),
            // The bytes were read straight out of the target's mapping.
            acquisition: "ok".into(),
            functions: published,
        });
        surfaces.extend(
            scanned
                .interfaces
                .iter()
                .filter(|interface| interface.table == Some(index))
                .map(|interface| SurfaceSummary {
                    source: format!("interface[{}] {}", interface.index, interface.name_class),
                    walk: table.walk.to_string(),
                    acquisition: "ok".into(),
                    functions: published,
                }),
        );
        targets.extend(
            scanned_table_rows(module, index).map(|(entry, object)| Target {
                name: entry.name,
                object,
                object_path: &entry.object_path,
                file_offset: entry.file_offset,
                fork_safe,
                semantic_authorized: scan_semantic,
                standard_layout_evidence,
                reproven_unfinished,
                name_authorized: authorized,
                unproven: (!authorized).then_some(UnprovenNames::HeuristicTable),
                table: Some(index),
                ordinal: standard_ordinal(entry.name).map(|ordinal| SlotOrdinal {
                    table_file_offset: table.file_offset,
                    ordinal,
                }),
                aliases: if score.exports && entry.object == exports.object {
                    exports.aliases_at(entry.name, entry.file_offset)
                } else {
                    Vec::new()
                },
            }),
        );
        skipped.extend(table.null_entries.iter().map(|name| Skipped {
            subject: presented_name(authorized, name).to_string(),
            reason: "null pointer".into(),
        }));
        // Unpinned subjects are the same ordinal labels (reconciliation records
        // them verbatim), so the same gate applies; the reasons keep the facts.
        skipped.extend(table.unpinned.iter().map(|skip| Skipped {
            subject: presented_name(authorized, &skip.subject).to_string(),
            reason: skip.reason.clone(),
        }));
    }
    Discovered {
        object: module.object,
        key: scanned.key,
        path: &scanned.path,
        module_named: module.scanned.module_hint.is_some(),
        source: "scan",
        tables,
        interfaces: scanned.interfaces.len(),
        surfaces,
        entries_seen,
        targets,
        skipped,
        scan_evidence: Some(ScanEvidence {
            tables: &scanned.tables,
            interfaces: &scanned.interfaces,
            exports,
        }),
    }
}

/// Which `provenance_objects[]` record carries the identity of an `objects[]` record.
/// Matching by equal path and identity first, then by one unique whole-file hash, is
/// what `validate_structure` guarantees. The two paths are *not* the same string in
/// general — `p11scope-discover` writes `objects[].path` as the `--module` argument
/// was spelled and `provenance_objects[].path` as `/proc/self/maps` renders it, which
/// differ for any provider named by symlink. A digest shared by multiple non-path
/// records is incomparable rather than first-wins authority.
///
/// Public because `main.rs::retarget_to_pins` rewrites the record this returns before
/// the plan is built: one relation used by both, rather than two written against
/// different fields, which is exactly how they drifted apart once already.
pub fn provenance_of(m: &Manifest, object: &ObjectRecord) -> Option<usize> {
    if let Some((index, provenance)) = m
        .provenance_objects
        .iter()
        .enumerate()
        .find(|(_, provenance)| provenance.path == object.path)
    {
        return (provenance.identity.sha256 == object.identity.sha256).then_some(index);
    }
    let sha256 = object.identity.sha256.as_deref()?;
    let mut matches = m
        .provenance_objects
        .iter()
        .enumerate()
        .filter(|(_, provenance)| provenance.identity.sha256.as_deref() == Some(sha256));
    let (index, _) = matches.next()?;
    matches.next().is_none().then_some(index)
}

/// The (device, inode) discovery recorded for a manifest object. Identity lives
/// in `provenance_objects`; `objects[]` carries only paths and hashes.
fn object_key(m: &Manifest, object: &ObjectRecord) -> Option<ObjectKey> {
    let provenance = &m.provenance_objects[provenance_of(m, object)?];
    Some(ObjectKey {
        device: Device {
            major: provenance.device_major,
            minor: provenance.device_minor,
        },
        inode: provenance.inode,
    })
}

#[cfg(test)]
fn build(m: &Manifest) -> AttachPlan {
    let mut ids = BTreeMap::new();
    for key in m.objects.iter().filter_map(|object| object_key(m, object)) {
        let next = PinnedObjectId(ids.len() as u32);
        ids.entry(key).or_insert(next);
    }
    let (discovered, orphaned) = lower_manifest(m, |key, _| ids.get(&key).copied(), |_, _| true);
    let mut plan = merge(
        discovered.into_iter().collect(),
        m.vendor_interfaces.len(),
        acquisition_label(&m.interface_list),
        &BTreeMap::new(),
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    );
    plan.skipped.extend(orphaned);
    plan
}

/// Upper-bound plan bytes one manifest code location (a surface function
/// or a located getter) can leave: a count triple and a skip, both sized,
/// since it leaves exactly one of the two.
fn measure_manifest_function(
    measured: &mut usize,
    name: &str,
    resolution: &Resolution,
    module_path: &str,
) -> Result<(), GraphRefusal> {
    // Upper bound: every function leaves both a count triple
    // and a skip (it leaves exactly one of the two).
    plan_add(
        measured,
        plan_bytes_for::<(String, PinnedObjectId, u64)>(1)?,
    )?;
    for _ in 0..3 {
        plan_add(measured, plan_text_bytes(name)?)?;
    }
    plan_add(measured, plan_bytes_for::<Target<'_>>(1)?)?;
    plan_add(measured, plan_tree_bytes::<AttachKey, ()>(1)?)?;
    plan_add(
        measured,
        plan_tree_bytes::<(String, PinnedObjectId, u64, usize), ()>(1)?,
    )?;
    plan_add(
        measured,
        plan_tree_bytes::<(String, PinnedObjectId, u64), usize>(1)?,
    )?;
    let mut reason = name
        .len()
        .checked_add(module_path.len())
        .and_then(|bytes| bytes.checked_add(128))
        .ok_or(GraphRefusal::Overflow)?;
    if let Resolution::UnusableFile { reason: cause, .. } = resolution {
        reason = reason
            .checked_add(cause.len())
            .ok_or(GraphRefusal::Overflow)?;
    }
    let reason = plan_byte_len(reason)?;
    plan_add(measured, plan_bytes_for::<Skipped>(5)?)?;
    for _ in 0..5 {
        plan_add(measured, plan_text_bytes(name)?)?;
        plan_add(measured, reason)?;
    }
    plan_add(measured, plan_tree_bytes::<(String, String), usize>(1)?)?;
    plan_add(
        measured,
        plan_tree_bytes::<(&'static str, String, String, usize), ()>(1)?,
    )?;
    plan_add(
        measured,
        plan_tree_bytes::<(&'static str, String, String, usize), ()>(1)?,
    )?;
    Ok(())
}

fn lower_manifest<'m>(
    m: &'m Manifest,
    mut pinned_id: impl FnMut(ObjectKey, &str) -> Option<PinnedObjectId>,
    mut compatible: impl FnMut(PinnedObjectId, PinnedObjectId) -> bool,
) -> (Option<Discovered<'m>>, Vec<Skipped>) {
    let mut tables = Vec::new();
    let mut surfaces = Vec::new();
    let mut targets = Vec::new();
    let mut skipped = Vec::new();
    let mut entries_seen = 0usize;

    // One lowering for every resolved code location the manifest names:
    // walked-surface functions and located getters alike.
    let mut lower_one = |name: &'m String,
                         resolution: &'m Resolution,
                         fork_safe: bool,
                         semantic_authorized: bool| {
        entries_seen += 1;
        let mut skip = |reason: String| {
            skipped.push(Skipped {
                subject: name.clone(),
                reason,
            })
        };
        match resolution {
            Resolution::Resolved {
                object,
                file_offset,
            } => {
                let Some(record) = m.objects.iter().find(|o| o.id == *object) else {
                    skip(format!("object id {object} missing from manifest"));
                    return;
                };
                let Some(key) = object_key(m, record) else {
                    skip(format!(
                        "object id {object} has no provenance record naming {}",
                        record.path
                    ));
                    return;
                };
                let Some(object) = pinned_id(key, &record.path) else {
                    skip(format!(
                        "object id {object} has no comparable pinned identity"
                    ));
                    return;
                };
                if let Some(provider) = m
                    .objects
                    .iter()
                    .find(|candidate| candidate.path == m.module_path)
                    .and_then(|candidate| {
                        object_key(m, candidate).and_then(|key| pinned_id(key, &candidate.path))
                    })
                    && !compatible(provider, object)
                {
                    skip(format!(
                        "object id {} has a different target ABI from the provider",
                        record.id
                    ));
                    return;
                }
                targets.push(Target {
                    name,
                    table: None,
                    ordinal: standard_ordinal(name).map(|ordinal| SlotOrdinal {
                        table_file_offset: None,
                        ordinal,
                    }),
                    aliases: Vec::new(),
                    object,
                    object_path: &record.path,
                    file_offset: *file_offset,
                    fork_safe,
                    semantic_authorized,
                    standard_layout_evidence: None,
                    reproven_unfinished: false,
                    name_authorized: true,
                    unproven: None,
                });
            }
            Resolution::NullPointer => skip("null pointer".into()),
            Resolution::NonFileBacked => skip("non-file-backed".into()),
            Resolution::Unmapped => skip("unmapped".into()),
            Resolution::UnusableFile { reason, .. } => skip(reason.clone()),
        }
    };
    for surface in &m.surfaces {
        surfaces.push(SurfaceSummary {
            source: source_label(&surface.source),
            walk: crate::manifest_input::effective_surface_walk(surface),
            acquisition: acquisition_label(&surface.acquisition),
            functions: surface.functions.len(),
        });
        tables.push(TableSummary {
            version: surface
                .version
                .map_or((0, 0), |version| (version.major, version.minor)),
            entries: surface.functions.len(),
            source: "manifest",
            file_offset: None,
            linkage: "manifest",
            exports_agreeing: None,
        });
        let fork_safe = matches!(
            &surface.source,
            SurfaceSource::Interface { flags, .. } if flags & 1 != 0
        );
        for f in &surface.functions {
            lower_one(&f.name, &f.resolution, fork_safe, true);
        }
    }

    // Located getters lower like function records (each counts its own
    // calls under its standard name); the observer reads the tables they
    // return at run time. They lower count-only: no walked table proves
    // their layout here, and the live table that later holds the same
    // getter is count-only too. A scanned table of the program object may
    // give the shared slot a count-only descriptor; when that table
    // retires, the merge keeps the descriptor rather than replacing the
    // probe (see `count_only_same`). A getter a walked surface already
    // records at the same place lowers once.
    for getter in &m.getters {
        let recorded = m
            .surfaces
            .iter()
            .flat_map(|surface| &surface.functions)
            .any(|function| function.name == getter.name);
        if !recorded {
            lower_one(&getter.name, &getter.resolution, false, false);
        }
    }
    let key = m
        .objects
        .iter()
        .find(|o| o.path == m.module_path)
        .and_then(|o| object_key(m, o));
    let Some(key) = key else {
        return (None, skipped);
    };
    let Some(module_record) = m.objects.iter().find(|o| o.path == m.module_path) else {
        return (None, skipped);
    };
    let Some(module_object) = pinned_id(key, &module_record.path) else {
        return (None, skipped);
    };

    // Selection activation remains a separate count-only path. Keep its
    // observation and target-admission gaps visible in the ordinary summary.
    let mut selection_gaps = Vec::new();
    for table in &m.selection_evidence.tables {
        if crate::manifest_input::selection_table_inventory_incomplete(&m.selection_evidence, table)
        {
            selection_gaps.push(Skipped {
                subject: format!("selection table {}", table.id),
                reason: format!(
                    "partial function inventory; {} words observed",
                    table.functions.len()
                ),
            });
        }
        for (ordinal, function) in table.functions.iter().enumerate() {
            let reason = match &function.resolution {
                Resolution::Resolved { object, .. } => {
                    match m.objects.iter().find(|record| record.id == *object) {
                        None => Some(format!("object id {object} missing from manifest")),
                        Some(record) => match object_key(m, record)
                            .and_then(|key| pinned_id(key, &record.path))
                        {
                            None => Some(format!(
                                "object id {object} has no comparable pinned identity"
                            )),
                            Some(target) if !compatible(module_object, target) => Some(format!(
                                "object id {object} has a different target ABI from the provider"
                            )),
                            Some(_) => None,
                        },
                    }
                }
                Resolution::NullPointer => None,
                Resolution::NonFileBacked => Some("non-file-backed".into()),
                Resolution::Unmapped => Some("unmapped".into()),
                Resolution::UnusableFile { reason, .. } => Some(reason.clone()),
            };
            if let Some(reason) = reason {
                selection_gaps.push(Skipped {
                    subject: format!("selection table {} ordinal {ordinal}", table.id),
                    reason,
                });
            }
        }
    }

    (
        Some(Discovered {
            object: module_object,
            // Informational only: every target carries the key of the object it
            // resolved into, which for a forwarded entry is a dependency, not this.
            key,
            path: &m.module_path,
            module_named: false,
            source: "manifest",
            tables,
            interfaces: m
                .surfaces
                .iter()
                .filter(|s| matches!(s.source, SurfaceSource::Interface { .. }))
                .count(),
            surfaces,
            entries_seen,
            targets,
            skipped,
            scan_evidence: None,
        }),
        selection_gaps,
    )
}

/// Lowers one resolved `--prearm-module` piece (packet 6.13, R2-D1-1/2).
/// Operator-side like a manifest piece (`scan_evidence: None`: admitted
/// whole under the unchanged caps), but with no tables, no interfaces and
/// no surfaces — a pre-arm input proves offsets, never tables. Targets
/// carry file-derived names, so they read operator-side like manifest
/// names; file selection is not attestation, so they stay count-only
/// unless an independently accepted manifest authorizes the same slot.
/// `fork_safe` stays false because no standard interface exposes them.
fn lower_prearm(piece: &PrearmPlanPiece) -> Discovered<'_> {
    let mut targets = Vec::new();
    let mut skipped = Vec::new();
    for (name, file_offset) in &piece.proved {
        targets.push(Target {
            name,
            object: piece.object,
            object_path: &piece.path,
            file_offset: *file_offset,
            fork_safe: false,
            semantic_authorized: false,
            standard_layout_evidence: None,
            reproven_unfinished: false,
            name_authorized: true,
            unproven: None,
            table: None,
            ordinal: standard_ordinal(name).map(|ordinal| SlotOrdinal {
                table_file_offset: None,
                ordinal,
            }),
            aliases: Vec::new(),
        });
    }
    for (name, file_offset) in &piece.non_executable {
        skipped.push(Skipped {
            subject: name.clone(),
            reason: format!(
                "{name}+{file_offset:#x} is outside every executable ELF segment; \
                 pre-arm attaches it only after ordinary scan corroboration"
            ),
        });
    }
    Discovered {
        object: piece.object,
        key: piece.key,
        path: &piece.path,
        module_named: false,
        source: "prearm",
        tables: Vec::new(),
        interfaces: 0,
        surfaces: Vec::new(),
        entries_seen: targets.len() + skipped.len(),
        targets,
        skipped,
        scan_evidence: None,
    }
}

/// Operator-declared attach keys per module object (packet 6.13, R2-D1-2/4):
/// manifest-claimed targets plus pre-arm export-proved targets, grouped by
/// the publishing module's object. Scan-decoded targets are never declared:
/// unproved functions attach only after ordinary scan corroboration. The
/// engine freezes this map's pre-arm entries as each watch's declared
/// endpoint set; an empty set means `unavailable`, never armed.
pub(crate) fn operator_target_keys(
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
    pinned: &PinnedObjects,
) -> BTreeMap<PinnedObjectId, BTreeSet<AttachKey>> {
    let (mut pinned_id, mut compatible) = pinned_manifest_lookups(pinned);
    let mut declared: BTreeMap<PinnedObjectId, BTreeSet<AttachKey>> = BTreeMap::new();
    for manifest in manifests {
        let (piece, _) = lower_manifest(manifest, &mut pinned_id, &mut compatible);
        if let Some(piece) = &piece {
            declared
                .entry(piece.object)
                .or_default()
                .extend(piece.targets.iter().map(|target| AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                }));
        }
    }
    for piece in prearm {
        declared
            .entry(piece.object)
            .or_default()
            .extend(piece.proved.iter().map(|(_, file_offset)| AttachKey {
                object: piece.object,
                file_offset: *file_offset,
            }));
    }
    declared
}

/// Conservative plan cursor: removal-only rebuild of an [`AttachPlan`] from
/// surviving sources, one bounded step per credit.
///
/// The cursor never grows: output slots are a subset of the old plan's, and
/// output modules are the already-admitted groups rebuilt from the surviving
/// sources. A slot survives exactly when a surviving source row still yields
/// its exact key (through the shared [`lower_scanned`]/[`lower_manifest`]
/// lowering), or when it is a provisional seed whose object still has an
/// admitted group (the rebuilt carry loop's module check). Everything else
/// retires in place. Growth in the sources (new keys, new groups) is ignored:
/// the delta's `new`/`replace` stay empty and historical refusals are kept.
///
/// Output assembly mirrors [`AttachPlan::extend_exact_prepared`]'s removal
/// path (retired slots stay in place with unchanged content, aggregate owners
/// merge the same way, retire rows leave in key order), and module summaries,
/// skips and surfaces replicate merge's per-group build (same dedup rules)
/// over the surviving groups, so a removal-only derivation equals the
/// rebuild-then-extend reference field for field. Admission is deliberately
/// not replicated: surviving groups were admitted under a tighter budget, so
/// they stay admitted; capacity refusals, spill counts and the broad-admit
/// flag affect only evidence the cursor carries over (see `assemble`). The
/// known divergences from a full rebuild are all growth-shaped (new slots,
/// resurrected retired keys, shared-target name narrowing, re-refusal reason
/// strings) and resolve to no-growth by design.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct PlanFence {
    token: u64,
    mutations: u64,
    slots: usize,
    modules: usize,
    skipped: usize,
}

// consumed by T4: the fence runs only inside the cursor poll.
#[allow(dead_code)]
impl PlanFence {
    /// Snapshots the fenced members. A poisoned token refuses at once, before
    /// any derivation step runs.
    pub(crate) fn snapshot(plan: &AttachPlan) -> Result<Self, GraphRefusal> {
        if plan.token.0 == PLAN_TOKEN_POISON {
            return Err(GraphRefusal::SourceChanged);
        }
        Ok(Self {
            token: plan.token.0,
            mutations: plan.mutations.0,
            slots: plan.slots.len(),
            modules: plan.modules.len(),
            skipped: plan.skipped.len(),
        })
    }

    pub(crate) fn check(&self, plan: &AttachPlan) -> Result<(), GraphRefusal> {
        if Self::snapshot(plan)? == *self {
            Ok(())
        } else {
            Err(GraphRefusal::SourceChanged)
        }
    }
}

/// Byte accounting mirrors `discovery::identity`'s conservative-copy
/// accounting, which is private to that module: every owned allocation below
/// is covered by the one measured reservation before it happens.
// consumed by T4: used only by the cursor measure phase.
#[allow(dead_code)]
fn plan_bytes_for<T>(count: usize) -> Result<usize, GraphRefusal> {
    count
        .checked_mul(std::mem::size_of::<T>())
        .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
        .ok_or(GraphRefusal::Overflow)
}

// consumed by T4: used only by the cursor measure phase.
#[allow(dead_code)]
fn plan_byte_len(len: usize) -> Result<usize, GraphRefusal> {
    len.checked_add(OWNED_ALLOCATION_PADDING)
        .ok_or(GraphRefusal::Overflow)
}

// consumed by T4: used only by the cursor measure phase.
#[allow(dead_code)]
fn plan_text_bytes(text: &str) -> Result<usize, GraphRefusal> {
    plan_byte_len(text.len())
}

// consumed by T4: used only by the cursor measure phase.
// Rust 1.99.1 B=6 BTree keeps every non-root node at >=5 keys, so n entries
// need at most 1+(n-1)/5 nodes; empty maps allocate nothing. Node size is the
// full internal size applied to every node.
#[allow(dead_code)]
fn plan_tree_bytes<K, V>(entries: usize) -> Result<usize, GraphRefusal> {
    fn align8(bytes: usize) -> Option<usize> {
        bytes.checked_add(7).map(|value| value & !7)
    }
    if std::mem::align_of::<K>() > 8 || std::mem::align_of::<V>() > 8 {
        return Err(GraphRefusal::Overflow);
    }
    let keys = std::mem::size_of::<K>()
        .checked_mul(11)
        .and_then(align8)
        .ok_or(GraphRefusal::Overflow)?;
    let values = std::mem::size_of::<V>()
        .checked_mul(11)
        .and_then(align8)
        .ok_or(GraphRefusal::Overflow)?;
    let node = 16usize
        .checked_add(keys)
        .and_then(|bytes| bytes.checked_add(values))
        .and_then(|bytes| bytes.checked_add(12 * 8))
        .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
        .ok_or(GraphRefusal::Overflow)?;
    let nodes = if entries == 0 {
        0
    } else {
        1 + (entries - 1) / 5
    };
    nodes.checked_mul(node).ok_or(GraphRefusal::Overflow)
}

// consumed by T4: used only by the cursor measure phase.
#[allow(dead_code)]
fn plan_add(total: &mut usize, bytes: usize) -> Result<(), GraphRefusal> {
    *total = total.checked_add(bytes).ok_or(GraphRefusal::Overflow)?;
    Ok(())
}

// consumed by T4: used only by the cursor copy/retire phases.
#[allow(dead_code)]
fn next_after<K: Ord + Clone, V: Clone>(map: &BTreeMap<K, V>, after: &Option<K>) -> Option<(K, V)> {
    use std::ops::Bound::{Excluded, Unbounded};
    match after {
        Some(key) => map.range((Excluded(key), Unbounded)).next(),
        None => map.first_key_value(),
    }
    .map(|(key, value)| (key.clone(), value.clone()))
}

// consumed by T4: constructed only by graph callers and cursor tests.
#[allow(dead_code)]
pub(crate) struct ConservativePlanSources<'a> {
    modules: &'a [ReconciledModule],
    manifests: &'a [Manifest],
    pins: &'a PinnedObjects,
    broad_admit: bool,
}

// consumed by T4: constructed only by graph callers and cursor tests.
#[allow(dead_code)]
impl<'a> ConservativePlanSources<'a> {
    pub(crate) fn new(
        modules: &'a [ReconciledModule],
        manifests: &'a [Manifest],
        pins: &'a PinnedObjects,
        broad_admit: bool,
    ) -> Self {
        Self {
            modules,
            manifests,
            pins,
            broad_admit,
        }
    }
}

// consumed by T4: stored in the graph backing until the old canonical is reclaimed.
#[allow(dead_code)]
pub(crate) struct InstalledPlanBacking {
    output: Option<ResourceLease>,
    header: Option<ResourceLease>,
}

/// One lowered source piece, fully owned so the cursor can suspend and
/// resume across credits without retaining source borrows. Targets are kept
/// only as occurrence-count triples plus their keys: names feed the
/// occurrence recount, keys feed the live set.
// consumed by T4: read only inside the cursor derivation.
#[allow(dead_code)]
struct OwnedPiece {
    object: PinnedObjectId,
    key: ObjectKey,
    path: String,
    /// The scanned piece's opened file matched an operator-named `--module`
    /// input, carried from [`Discovered::module_named`]. Kept for copy
    /// fidelity; the removal-only cursor never re-admits, so no admission
    /// pass reads it back.
    module_named: bool,
    source: &'static str,
    tables: Vec<TableSummary>,
    interfaces: usize,
    surfaces: Vec<SurfaceSummary>,
    count_targets: Vec<(String, PinnedObjectId, u64)>,
    skipped: Vec<Skipped>,
}

// consumed by T4: called only by the cursor lowering phase.
#[allow(dead_code)]
fn own_piece(piece: Discovered<'_>) -> OwnedPiece {
    OwnedPiece {
        object: piece.object,
        key: piece.key,
        path: piece.path.to_owned(),
        module_named: piece.module_named,
        source: piece.source,
        tables: piece.tables,
        interfaces: piece.interfaces,
        surfaces: piece.surfaces,
        count_targets: piece
            .targets
            .iter()
            .map(|target| (target.name.to_owned(), target.object, target.file_offset))
            .collect(),
        skipped: piece.skipped,
    }
}

/// One old plan module, cached for the slot remap, refusal attribution
/// and its deciding admission class (which survives with the module).
// consumed by T4: read only inside the cursor derivation.
#[allow(dead_code)]
struct OldModuleInfo {
    id: ModuleId,
    object: PinnedObjectId,
    path: String,
    admission_class: Option<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
// consumed by T4: transitioned only inside the cursor derivation.
#[allow(dead_code)]
enum ConservativePlanPhase {
    New,
    Measure,
    Measured,
    Lower,
    DrainKeys,
    RecordModules,
    Replicate,
    Derive,
    CopyMaps,
    Retire,
    Ready,
    Installed,
    Cancelled,
    Refused,
    Reclaim,
    Reclaimed,
}

// consumed by T4: driven only by graph callers and cursor tests.
#[allow(dead_code)]
pub(crate) struct ConservativePlanCursor {
    phase: ConservativePlanPhase,
    fence: Option<PlanFence>,
    refusal: Option<GraphRefusal>,
    broad_admit: bool,
    // Measure (allocation-free lens only).
    measured: usize,
    measured_slots: usize,
    required: Option<usize>,
    measure_stage: u8,
    measure_slot: usize,
    measure_module: usize,
    measure_source: usize,
    measure_table: usize,
    measure_manifest: usize,
    measure_surface: usize,
    measure_ordinals_after: Option<AttachKey>,
    measure_identities_after: Option<PinnedObjectId>,
    measure_provisional_after: Option<AttachKey>,
    measure_reasons_after: Option<AttachKey>,
    measure_refused: usize,
    measure_skipped: usize,
    // Owned derivation state (allocated after the reservation).
    storage: Option<ResourceLease>,
    live: BTreeSet<AttachKey>,
    pieces: Vec<OwnedPiece>,
    groups: BTreeMap<PinnedObjectId, Vec<usize>>,
    group_order: Vec<PinnedObjectId>,
    manifest_orphaned: Vec<Skipped>,
    orphan_idx: usize,
    old_modules: Vec<OldModuleInfo>,
    old_id_objects: BTreeMap<ModuleId, PinnedObjectId>,
    old_objects: BTreeSet<PinnedObjectId>,
    old_paths: BTreeSet<String>,
    surviving_paths: BTreeSet<String>,
    stable_ids: BTreeMap<PinnedObjectId, ModuleId>,
    lower_source: usize,
    lower_manifest: usize,
    drain_piece: usize,
    drain_target: usize,
    record_module: usize,
    replicate_group: usize,
    replicate_step: u8,
    replicate_piece: usize,
    replicate_item: usize,
    replicate_count_only: bool,
    in_summary: Option<ModuleSummary>,
    piece_tables: Vec<TableSummary>,
    piece_surfaces: Vec<SurfaceSummary>,
    piece_skip_occurrences: BTreeMap<(String, String), usize>,
    seen_tables: Vec<(&'static str, TableSummary, usize)>,
    seen_surfaces: Vec<(&'static str, SurfaceSummary, usize)>,
    seen_skips: BTreeSet<(&'static str, String, String, usize)>,
    counter: OccurrenceCounter<String, String>,
    within_targets: BTreeMap<(String, PinnedObjectId, u64), usize>,
    within_skips: BTreeMap<(String, String), usize>,
    entries_seen: usize,
    derive_slot: usize,
    output_slots: Vec<Slot>,
    output_slot_by_key: BTreeMap<AttachKey, usize>,
    output_retired: BTreeSet<usize>,
    output_owners: Vec<AggregateOwner>,
    retired_by_cursor: BTreeSet<usize>,
    ambiguous_count: usize,
    output_modules: Vec<ModuleSummary>,
    output_skipped: Vec<Skipped>,
    output_surfaces: Vec<SurfaceSummary>,
    copy_stage: u8,
    copy_key: Option<AttachKey>,
    copy_object: Option<PinnedObjectId>,
    copy_provisional: Option<AttachKey>,
    copy_reasons: Option<AttachKey>,
    copy_index: usize,
    output_ordinals: BTreeMap<AttachKey, BTreeSet<SlotOrdinal>>,
    output_identities: BTreeMap<PinnedObjectId, TargetObject>,
    output_provisional: BTreeMap<AttachKey, PinnedObjectId>,
    output_reasons: BTreeMap<AttachKey, BTreeSet<UnprovenNames>>,
    output_refused: Vec<(PinnedObjectId, Skipped, RefusalKind)>,
    output_modules_skipped: Vec<Skipped>,
    retire_slot: usize,
    retire_key: Option<AttachKey>,
    output_removed: Vec<u32>,
    output_retire: Vec<Slot>,
    output: Option<AttachPlan>,
    delta: Option<AttachDelta>,
    old: Option<AttachPlan>,
    reclaim_step: u8,
}

// consumed by T4: driven only by graph callers and cursor tests.
#[allow(dead_code)]
impl ConservativePlanCursor {
    pub(crate) fn new() -> Self {
        Self {
            phase: ConservativePlanPhase::New,
            fence: None,
            refusal: None,
            broad_admit: false,
            measured: 0,
            measured_slots: 0,
            required: None,
            measure_stage: 0,
            measure_slot: 0,
            measure_module: 0,
            measure_source: 0,
            measure_table: 0,
            measure_manifest: 0,
            measure_surface: 0,
            measure_ordinals_after: None,
            measure_identities_after: None,
            measure_provisional_after: None,
            measure_reasons_after: None,
            measure_refused: 0,
            measure_skipped: 0,
            storage: None,
            live: BTreeSet::new(),
            pieces: Vec::new(),
            groups: BTreeMap::new(),
            group_order: Vec::new(),
            manifest_orphaned: Vec::new(),
            orphan_idx: 0,
            old_modules: Vec::new(),
            old_id_objects: BTreeMap::new(),
            old_objects: BTreeSet::new(),
            old_paths: BTreeSet::new(),
            surviving_paths: BTreeSet::new(),
            stable_ids: BTreeMap::new(),
            lower_source: 0,
            lower_manifest: 0,
            drain_piece: 0,
            drain_target: 0,
            record_module: 0,
            replicate_group: 0,
            replicate_step: 0,
            replicate_piece: 0,
            replicate_item: 0,
            replicate_count_only: false,
            in_summary: None,
            piece_tables: Vec::new(),
            piece_surfaces: Vec::new(),
            piece_skip_occurrences: BTreeMap::new(),
            seen_tables: Vec::new(),
            seen_surfaces: Vec::new(),
            seen_skips: BTreeSet::new(),
            counter: OccurrenceCounter::default(),
            within_targets: BTreeMap::new(),
            within_skips: BTreeMap::new(),
            entries_seen: 0,
            derive_slot: 0,
            output_slots: Vec::new(),
            output_slot_by_key: BTreeMap::new(),
            output_retired: BTreeSet::new(),
            output_owners: Vec::new(),
            retired_by_cursor: BTreeSet::new(),
            ambiguous_count: 0,
            output_modules: Vec::new(),
            output_skipped: Vec::new(),
            output_surfaces: Vec::new(),
            copy_stage: 0,
            copy_key: None,
            copy_object: None,
            copy_provisional: None,
            copy_reasons: None,
            copy_index: 0,
            output_ordinals: BTreeMap::new(),
            output_identities: BTreeMap::new(),
            output_provisional: BTreeMap::new(),
            output_reasons: BTreeMap::new(),
            output_refused: Vec::new(),
            output_modules_skipped: Vec::new(),
            retire_slot: 0,
            retire_key: None,
            output_removed: Vec::new(),
            output_retire: Vec::new(),
            output: None,
            delta: None,
            old: None,
            reclaim_step: 0,
        }
    }

    pub(crate) fn required_bytes(&self) -> Option<usize> {
        self.required
    }

    pub(crate) fn plan(&self) -> Option<&AttachPlan> {
        self.output.as_ref()
    }

    pub(crate) fn delta(&self) -> Option<&AttachDelta> {
        self.delta.as_ref()
    }

    pub(crate) fn removed(&self) -> Option<&[u32]> {
        if self.phase == ConservativePlanPhase::Ready
            || self.phase == ConservativePlanPhase::Installed
        {
            Some(&self.output_removed)
        } else {
            None
        }
    }
}

// consumed by T4: polled only by graph callers and cursor tests.
#[allow(dead_code)]
impl AttachPlan {
    /// Removal-only rebuild of this plan from surviving sources, one bounded
    /// step per credit. See the [`ConservativePlanCursor`] docs for the
    /// derivation rules.
    pub(crate) fn poll_conservative_rebuild(
        &self,
        source: ConservativePlanSources<'_>,
        stable_id: &mut dyn FnMut(PinnedObjectId) -> Option<ModuleId>,
        cursor: &mut ConservativePlanCursor,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        match cursor.fence {
            Some(fence) => fence.check(self)?,
            None => cursor.fence = Some(PlanFence::snapshot(self)?),
        }
        if cursor.phase == ConservativePlanPhase::Cancelled {
            return Err(GraphRefusal::Cancelled);
        }
        if cursor.phase == ConservativePlanPhase::Refused {
            return Err(cursor.refusal.expect("a refused cursor keeps its refusal"));
        }
        if cursor.phase == ConservativePlanPhase::Ready
            || cursor.phase == ConservativePlanPhase::Installed
        {
            return Ok(GraphStep::Ready);
        }
        if cursor.phase == ConservativePlanPhase::Reclaim
            || cursor.phase == ConservativePlanPhase::Reclaimed
        {
            return Err(GraphRefusal::Cancelled);
        }
        for _ in 0..work {
            if cursor.advance(self, &source, stable_id, reserve)? {
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }

    /// An empty plan shell under the given policy/scope for the conservative
    /// cursor to fill in strided. O(1): no slots, no tables.
    fn empty_like(admission_policy: AdmissionPolicy, admission_scope: AdmissionScope) -> Self {
        let mut out = Self::from_indexed_slots(Vec::new(), admission_policy)
            .expect("an empty slot vec is always a valid plan");
        out.admission_scope = admission_scope;
        out
    }

    #[cfg(test)]
    pub(crate) fn poison_token_for_test(&mut self) {
        self.token = PlanToken(PLAN_TOKEN_POISON);
    }
}

// consumed by T4: stepped only inside the cursor derivation.
#[allow(dead_code)]
impl ConservativePlanCursor {
    /// One bounded derivation step. Returns `true` exactly when the step
    /// reached `Ready`.
    fn advance(
        &mut self,
        old: &AttachPlan,
        source: &ConservativePlanSources<'_>,
        stable_id: &mut dyn FnMut(PinnedObjectId) -> Option<ModuleId>,
        reserve: &SemanticResourceReserver,
    ) -> Result<bool, GraphRefusal> {
        match self.step(old, source, stable_id, reserve) {
            Ok(ready) => Ok(ready),
            Err(refusal) => {
                // A short pool is retryable: the measured derivation stays in
                // place and the next credit re-attempts the reservation.
                // Every other refusal is terminal for this derivation.
                if !matches!(refusal, GraphRefusal::Storage(_)) {
                    self.phase = ConservativePlanPhase::Refused;
                    self.refusal = Some(refusal);
                }
                Err(refusal)
            }
        }
    }

    fn step(
        &mut self,
        old: &AttachPlan,
        source: &ConservativePlanSources<'_>,
        stable_id: &mut dyn FnMut(PinnedObjectId) -> Option<ModuleId>,
        reserve: &SemanticResourceReserver,
    ) -> Result<bool, GraphRefusal> {
        match self.phase {
            ConservativePlanPhase::New => {
                self.broad_admit = source.broad_admit;
                self.measured_slots = old.slots.len();
                self.phase = ConservativePlanPhase::Measure;
                self.measure_one(old, source)
            }
            ConservativePlanPhase::Measure => self.measure_one(old, source),
            ConservativePlanPhase::Measured => self.reserve_one(reserve),
            ConservativePlanPhase::Lower => self.lower_one(source),
            ConservativePlanPhase::DrainKeys => self.drain_one_key(),
            ConservativePlanPhase::RecordModules => self.record_one_module(old),
            ConservativePlanPhase::Replicate => self.replicate_one(stable_id),
            ConservativePlanPhase::Derive => self.derive_one_slot(old),
            ConservativePlanPhase::CopyMaps => self.copy_one_map_entry(old),
            ConservativePlanPhase::Retire => self.retire_one(old),
            ConservativePlanPhase::Ready
            | ConservativePlanPhase::Installed
            | ConservativePlanPhase::Reclaim
            | ConservativePlanPhase::Reclaimed
            | ConservativePlanPhase::Cancelled
            | ConservativePlanPhase::Refused => Err(GraphRefusal::Cancelled),
        }
    }

    /// One measure unit: O(1) lens only, no allocation, no queries. Stage
    /// order is old slots, old modules, source modules (header plus one table
    /// each), manifests (header plus one surface each), the carried maps, then
    /// the fixed tail that publishes the requirement.
    fn measure_one(
        &mut self,
        old: &AttachPlan,
        source: &ConservativePlanSources<'_>,
    ) -> Result<bool, GraphRefusal> {
        use std::ops::Bound::{Excluded, Unbounded};
        match self.measure_stage {
            0 => {
                let Some(slot) = old.slots.get(self.measure_slot) else {
                    self.measure_stage = 1;
                    return Ok(false);
                };
                // The output slot clone plus every per-slot structure it may
                // fill: key index, retirement set, aggregate owner, and the
                // removal-only delta rows.
                plan_add(&mut self.measured, plan_bytes_for::<Slot>(1)?)?;
                plan_add(&mut self.measured, plan_text_bytes(&slot.object_path)?)?;
                for name in &slot.names {
                    plan_add(&mut self.measured, plan_text_bytes(name)?)?;
                }
                plan_add(
                    &mut self.measured,
                    plan_bytes_for::<ModuleId>(slot.module_ids.len())?,
                )?;
                plan_add(&mut self.measured, plan_bytes_for::<AggregateOwner>(1)?)?;
                plan_add(&mut self.measured, plan_tree_bytes::<AttachKey, usize>(1)?)?;
                plan_add(&mut self.measured, plan_tree_bytes::<usize, ()>(1)?)?;
                plan_add(&mut self.measured, plan_bytes_for::<u32>(1)?)?;
                self.measure_slot += 1;
                Ok(false)
            }
            1 => {
                let Some(module) = old.modules.get(self.measure_module) else {
                    self.measure_stage = 2;
                    return Ok(false);
                };
                // The remap cache entry plus its index and attribution sets.
                plan_add(&mut self.measured, plan_bytes_for::<OldModuleInfo>(1)?)?;
                plan_add(&mut self.measured, plan_text_bytes(&module.path)?)?;
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<ModuleId, PinnedObjectId>(1)?,
                )?;
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<PinnedObjectId, ()>(1)?,
                )?;
                plan_add(&mut self.measured, plan_text_bytes(&module.path)?)?;
                self.measure_module += 1;
                Ok(false)
            }
            2 => {
                let Some(module) = source.modules.get(self.measure_source) else {
                    self.measure_stage = 3;
                    return Ok(false);
                };
                if self.measure_table == 0 {
                    // The owned-piece shell plus one upper-bound entry per
                    // group-level structure this piece may open.
                    plan_add(&mut self.measured, plan_bytes_for::<OwnedPiece>(1)?)?;
                    plan_add(&mut self.measured, plan_text_bytes(&module.scanned.path)?)?;
                    plan_add(
                        &mut self.measured,
                        plan_bytes_for::<TableSummary>(module.scanned.tables.len())?,
                    )?;
                    plan_add(
                        &mut self.measured,
                        plan_tree_bytes::<PinnedObjectId, Vec<usize>>(1)?,
                    )?;
                    plan_add(&mut self.measured, plan_bytes_for::<PinnedObjectId>(1)?)?;
                    plan_add(&mut self.measured, plan_bytes_for::<ModuleId>(1)?)?;
                    plan_add(&mut self.measured, plan_bytes_for::<ModuleSummary>(1)?)?;
                    plan_add(&mut self.measured, plan_text_bytes(&module.scanned.path)?)?;
                }
                let Some(table) = module.scanned.tables.get(self.measure_table) else {
                    self.measure_source += 1;
                    self.measure_table = 0;
                    return Ok(false);
                };
                // Owned count triples plus the two occurrence structures that
                // clone each name again, the transient lowered targets, and
                // the live-set entry.
                for entry in &table.entries {
                    plan_add(
                        &mut self.measured,
                        plan_bytes_for::<(String, PinnedObjectId, u64)>(1)?,
                    )?;
                    for _ in 0..3 {
                        plan_add(&mut self.measured, plan_text_bytes(entry.name)?)?;
                    }
                    plan_add(&mut self.measured, plan_bytes_for::<Target<'_>>(1)?)?;
                    plan_add(
                        &mut self.measured,
                        plan_bytes_for::<&str>(module.exports.len())?,
                    )?;
                    plan_add(&mut self.measured, plan_tree_bytes::<AttachKey, ()>(1)?)?;
                    plan_add(
                        &mut self.measured,
                        plan_tree_bytes::<(String, PinnedObjectId, u64, usize), ()>(1)?,
                    )?;
                    plan_add(
                        &mut self.measured,
                        plan_tree_bytes::<(String, PinnedObjectId, u64), usize>(1)?,
                    )?;
                }
                for skip in &table.unpinned {
                    self.measure_skip_texts(&skip.subject, &skip.reason)?;
                }
                for null in &table.null_entries {
                    self.measure_skip_texts(null, "null pointer")?;
                    // The subject may instead present as `unknown`.
                    for _ in 0..5 {
                        plan_add(&mut self.measured, plan_text_bytes("unknown")?)?;
                    }
                }
                // One table summary plus its surfaces (the table surface and,
                // upper bound, one per interface), each held three times
                // (piece, dedup seen-set, output clone).
                for _ in 0..3 {
                    plan_add(&mut self.measured, plan_bytes_for::<TableSummary>(1)?)?;
                }
                let surfaces = module
                    .scanned
                    .interfaces
                    .len()
                    .checked_add(1)
                    .ok_or(GraphRefusal::Overflow)?;
                for _ in 0..surfaces {
                    for _ in 0..3 {
                        plan_add(&mut self.measured, plan_bytes_for::<SurfaceSummary>(1)?)?;
                        plan_add(&mut self.measured, plan_text_bytes(&module.scanned.path)?)?;
                        plan_add(&mut self.measured, plan_byte_len(32)?)?;
                        plan_add(&mut self.measured, plan_text_bytes(table.walk)?)?;
                        plan_add(&mut self.measured, plan_text_bytes("ok")?)?;
                    }
                }
                self.measure_table += 1;
                Ok(false)
            }
            3 => {
                let Some(manifest) = source.manifests.get(self.measure_manifest) else {
                    self.measure_stage = 4;
                    return Ok(false);
                };
                if self.measure_surface == 0 {
                    plan_add(&mut self.measured, plan_bytes_for::<OwnedPiece>(1)?)?;
                    plan_add(&mut self.measured, plan_text_bytes(&manifest.module_path)?)?;
                    plan_add(
                        &mut self.measured,
                        plan_bytes_for::<TableSummary>(manifest.surfaces.len())?,
                    )?;
                    plan_add(
                        &mut self.measured,
                        plan_bytes_for::<SurfaceSummary>(manifest.surfaces.len())?,
                    )?;
                    plan_add(
                        &mut self.measured,
                        plan_tree_bytes::<PinnedObjectId, Vec<usize>>(1)?,
                    )?;
                    plan_add(&mut self.measured, plan_bytes_for::<PinnedObjectId>(1)?)?;
                    plan_add(&mut self.measured, plan_bytes_for::<ModuleId>(1)?)?;
                    plan_add(&mut self.measured, plan_bytes_for::<ModuleSummary>(1)?)?;
                    plan_add(&mut self.measured, plan_text_bytes(&manifest.module_path)?)?;
                }
                let Some(surface) = manifest.surfaces.get(self.measure_surface) else {
                    // Located getters lower like function records.
                    for getter in &manifest.getters {
                        measure_manifest_function(
                            &mut self.measured,
                            &getter.name,
                            &getter.resolution,
                            &manifest.module_path,
                        )?;
                    }
                    self.measure_manifest += 1;
                    self.measure_surface = 0;
                    return Ok(false);
                };
                for function in &surface.functions {
                    measure_manifest_function(
                        &mut self.measured,
                        &function.name,
                        &function.resolution,
                        &manifest.module_path,
                    )?;
                }
                // The surface summary, three lives; label bytes from the
                // source records (walk/acquisition details are read, never
                // copied here).
                let (source_len, walk_len, acquisition_len) = manifest_surface_label_bytes(surface);
                for _ in 0..3 {
                    plan_add(&mut self.measured, plan_bytes_for::<SurfaceSummary>(1)?)?;
                    plan_add(&mut self.measured, plan_byte_len(source_len)?)?;
                    plan_add(&mut self.measured, plan_byte_len(walk_len)?)?;
                    plan_add(&mut self.measured, plan_byte_len(acquisition_len)?)?;
                }
                self.measure_surface += 1;
                Ok(false)
            }
            4 => {
                let next = match &self.measure_ordinals_after {
                    Some(after) => old.slot_ordinals.range((Excluded(after), Unbounded)).next(),
                    None => old.slot_ordinals.first_key_value(),
                };
                let Some((key, ordinals)) = next else {
                    self.measure_stage = 5;
                    self.measure_ordinals_after = None;
                    return Ok(false);
                };
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<AttachKey, BTreeSet<SlotOrdinal>>(1)?,
                )?;
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<SlotOrdinal, ()>(ordinals.len())?,
                )?;
                self.measure_ordinals_after = Some(*key);
                Ok(false)
            }
            5 => {
                let next = match &self.measure_identities_after {
                    Some(after) => old
                        .object_identities
                        .range((Excluded(after), Unbounded))
                        .next(),
                    None => old.object_identities.first_key_value(),
                };
                let Some((object, identity)) = next else {
                    self.measure_stage = 6;
                    self.measure_identities_after = None;
                    return Ok(false);
                };
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<PinnedObjectId, TargetObject>(1)?,
                )?;
                if let Some(sha) = &identity.sha256 {
                    plan_add(&mut self.measured, plan_text_bytes(sha)?)?;
                }
                self.measure_identities_after = Some(*object);
                Ok(false)
            }
            6 => {
                let next = match &self.measure_provisional_after {
                    Some(after) => old
                        .provisional_get_function_list
                        .range((Excluded(after), Unbounded))
                        .next(),
                    None => old.provisional_get_function_list.first_key_value(),
                };
                let Some((key, _)) = next else {
                    self.measure_stage = 7;
                    self.measure_provisional_after = None;
                    return Ok(false);
                };
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<AttachKey, PinnedObjectId>(1)?,
                )?;
                self.measure_provisional_after = Some(*key);
                Ok(false)
            }
            7 => {
                let Some((_, skip, _)) = old.refused_module_objects.get(self.measure_refused)
                else {
                    self.measure_stage = 8;
                    return Ok(false);
                };
                plan_add(
                    &mut self.measured,
                    plan_bytes_for::<(PinnedObjectId, Skipped, RefusalKind)>(1)?,
                )?;
                plan_add(&mut self.measured, plan_text_bytes(&skip.subject)?)?;
                plan_add(&mut self.measured, plan_text_bytes(&skip.reason)?)?;
                self.measure_refused += 1;
                Ok(false)
            }
            8 => {
                let Some(skip) = old.modules_skipped.get(self.measure_skipped) else {
                    self.measure_stage = 9;
                    return Ok(false);
                };
                plan_add(&mut self.measured, plan_bytes_for::<Skipped>(1)?)?;
                plan_add(&mut self.measured, plan_text_bytes(&skip.subject)?)?;
                plan_add(&mut self.measured, plan_text_bytes(&skip.reason)?)?;
                self.measure_skipped += 1;
                Ok(false)
            }
            9 => {
                let next = match &self.measure_reasons_after {
                    Some(after) => old
                        .slot_unnamed_reasons
                        .range((Excluded(after), Unbounded))
                        .next(),
                    None => old.slot_unnamed_reasons.first_key_value(),
                };
                let Some((key, reasons)) = next else {
                    self.measure_stage = 10;
                    self.measure_reasons_after = None;
                    return Ok(false);
                };
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<AttachKey, BTreeSet<UnprovenNames>>(1)?,
                )?;
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<UnprovenNames, ()>(reasons.len())?,
                )?;
                self.measure_reasons_after = Some(*key);
                Ok(false)
            }
            _ => {
                // Fixed tail: stack-resident shells need no charge; every heap
                // byte is covered per element above.
                self.required = Some(self.measured);
                self.phase = ConservativePlanPhase::Measured;
                Ok(false)
            }
        }
    }

    /// One skip's five lives: owned piece, dedup seen-set, occurrence
    /// within-map, module summary, and plan-level output.
    fn measure_skip_texts(&mut self, subject: &str, reason: &str) -> Result<(), GraphRefusal> {
        plan_add(&mut self.measured, plan_bytes_for::<Skipped>(5)?)?;
        for _ in 0..5 {
            plan_add(&mut self.measured, plan_text_bytes(subject)?)?;
            plan_add(&mut self.measured, plan_text_bytes(reason)?)?;
        }
        plan_add(
            &mut self.measured,
            plan_tree_bytes::<(String, String), usize>(1)?,
        )?;
        plan_add(
            &mut self.measured,
            plan_tree_bytes::<(&'static str, String, String, usize), ()>(1)?,
        )?;
        plan_add(
            &mut self.measured,
            plan_tree_bytes::<(&'static str, String, String, usize), ()>(1)?,
        )?;
        Ok(())
    }

    fn reserve_one(&mut self, reserve: &SemanticResourceReserver) -> Result<bool, GraphRefusal> {
        let required = self.required.expect("measured before reserve");
        match reserve.reserve(required) {
            Ok(lease) => {
                self.storage = Some(lease);
                // The removal index, preallocated from the measure (upper
                // bound: every old slot).
                self.output_removed = Vec::with_capacity(self.measured_slots);
                self.phase = ConservativePlanPhase::Lower;
                Ok(false)
            }
            Err(refusal) => Err(GraphRefusal::Storage(refusal)),
        }
    }

    /// One lowering unit: one source piece through the shared lowering,
    /// converted to owned form. Piece lowering is O(piece) per unit (one
    /// view's single-object decode); every per-row step downstream is
    /// strided.
    fn lower_one(&mut self, source: &ConservativePlanSources<'_>) -> Result<bool, GraphRefusal> {
        if let Some(module) = source.modules.get(self.lower_source) {
            self.push_piece(own_piece(lower_scanned(module)));
            self.lower_source += 1;
            return Ok(false);
        }
        if let Some(manifest) = source.manifests.get(self.lower_manifest) {
            let (pinned_id, compatible) = pinned_manifest_lookups(source.pins);
            let (piece, orphaned) = lower_manifest(manifest, pinned_id, compatible);
            if let Some(piece) = piece {
                self.push_piece(own_piece(piece));
            }
            // Orphaned manifest skips are rare resolution failures; they move
            // to the plan tail after the group skips, in manifest order.
            self.manifest_orphaned.extend(orphaned);
            self.lower_manifest += 1;
            return Ok(false);
        }
        self.phase = ConservativePlanPhase::DrainKeys;
        Ok(false)
    }

    fn push_piece(&mut self, piece: OwnedPiece) {
        let index = self.pieces.len();
        let object = piece.object;
        self.groups
            .entry(object)
            .or_insert_with(|| {
                self.group_order.push(object);
                Vec::new()
            })
            .push(index);
        self.pieces.push(piece);
    }

    /// One live-key unit: one lowered row into the live set.
    fn drain_one_key(&mut self) -> Result<bool, GraphRefusal> {
        while let Some(piece) = self.pieces.get(self.drain_piece) {
            let next =
                piece
                    .count_targets
                    .get(self.drain_target)
                    .map(|(_, object, file_offset)| AttachKey {
                        object: *object,
                        file_offset: *file_offset,
                    });
            match next {
                Some(key) => {
                    self.live.insert(key);
                    self.drain_target += 1;
                    return Ok(false);
                }
                None => {
                    self.drain_piece += 1;
                    self.drain_target = 0;
                }
            }
        }
        self.phase = ConservativePlanPhase::RecordModules;
        Ok(false)
    }

    /// One remap-cache unit: one old module's identity triple plus its index
    /// and attribution entries.
    fn record_one_module(&mut self, old: &AttachPlan) -> Result<bool, GraphRefusal> {
        let Some(module) = old.modules.get(self.record_module) else {
            self.phase = ConservativePlanPhase::Replicate;
            return Ok(false);
        };
        self.old_modules.push(OldModuleInfo {
            id: module.id,
            object: module.object,
            path: module.path.clone(),
            admission_class: module.admission_class,
        });
        self.old_id_objects.insert(module.id, module.object);
        self.old_objects.insert(module.object);
        self.old_paths.insert(module.path.clone());
        self.record_module += 1;
        Ok(false)
    }

    /// One replication unit within the current group. Groups replicate in
    /// first-seen order; only already-admitted groups produce summaries (no
    /// growth at Q), while every group feeds the occurrence recount.
    fn replicate_one(
        &mut self,
        stable_id: &mut dyn FnMut(PinnedObjectId) -> Option<ModuleId>,
    ) -> Result<bool, GraphRefusal> {
        let Some(object) = self.group_order.get(self.replicate_group).copied() else {
            // All groups done: orphaned manifest skips tail the plan skips.
            if self.orphan_idx < self.manifest_orphaned.len() {
                let skip = self.manifest_orphaned[self.orphan_idx].clone();
                self.output_skipped.push(skip);
                self.orphan_idx += 1;
                return Ok(false);
            }
            self.phase = ConservativePlanPhase::Derive;
            return Ok(false);
        };
        match self.replicate_step {
            0 => {
                self.counter.clear();
                self.piece_tables.clear();
                self.piece_surfaces.clear();
                self.piece_skip_occurrences.clear();
                if !self.old_objects.contains(&object) {
                    // Growth refused: the group feeds only the recount.
                    self.replicate_count_only = true;
                    self.replicate_step = 5;
                    self.replicate_piece = 0;
                    self.replicate_item = 0;
                    return Ok(false);
                }
                let Some(stable) = stable_id(object) else {
                    return Err(GraphRefusal::Identity);
                };
                self.stable_ids.insert(object, stable);
                let first = self
                    .groups
                    .get(&object)
                    .and_then(|pieces| pieces.first().copied())
                    .ok_or(GraphRefusal::Identity)?;
                let piece = self.pieces.get(first).ok_or(GraphRefusal::Identity)?;
                // The admission class survives with the module: the old plan
                // already classified it, and replication must not drop it.
                let admission_class = self
                    .old_modules
                    .iter()
                    .find(|info| info.object == object)
                    .and_then(|info| info.admission_class);
                self.in_summary = Some(ModuleSummary {
                    id: stable,
                    object,
                    key: piece.key,
                    path: piece.path.clone(),
                    tables: Vec::new(),
                    interfaces: 0,
                    source: piece.source,
                    corroborated: false,
                    skipped: Vec::new(),
                    admission_class,
                });
                self.surviving_paths.insert(piece.path.clone());
                self.replicate_count_only = false;
                self.replicate_step = 1;
                self.replicate_piece = 0;
                self.replicate_item = 0;
                Ok(false)
            }
            1 => self.replicate_tables(object),
            2 => self.replicate_surfaces(object),
            3 => self.replicate_skips(object),
            4 => self.replicate_interfaces(object),
            5 => self.replicate_counts(object),
            _ => {
                self.entries_seen = self
                    .entries_seen
                    .checked_add(self.counter.count())
                    .ok_or(GraphRefusal::Overflow)?;
                if !self.replicate_count_only {
                    let summary = self.in_summary.take().ok_or(GraphRefusal::Identity)?;
                    self.output_modules.push(summary);
                }
                self.in_summary = None;
                self.seen_tables.clear();
                self.seen_surfaces.clear();
                self.seen_skips.clear();
                self.replicate_count_only = false;
                self.replicate_group += 1;
                self.replicate_step = 0;
                self.replicate_piece = 0;
                self.replicate_item = 0;
                Ok(false)
            }
        }
    }

    /// The current group's piece at position, or `None` once exhausted.
    fn group_piece(
        &self,
        object: PinnedObjectId,
        position: usize,
    ) -> Result<Option<usize>, GraphRefusal> {
        self.groups
            .get(&object)
            .ok_or(GraphRefusal::Identity)
            .map(|pieces| pieces.get(position).copied())
    }

    /// One table unit: merge's per-piece table dedup, verbatim.
    fn replicate_tables(&mut self, object: PinnedObjectId) -> Result<bool, GraphRefusal> {
        let piece_idx = self.group_piece(object, self.replicate_piece)?;
        let Some(piece_idx) = piece_idx else {
            self.replicate_step = 2;
            self.replicate_piece = 0;
            self.replicate_item = 0;
            return Ok(false);
        };
        let piece = self.pieces.get(piece_idx).ok_or(GraphRefusal::Identity)?;
        let Some(table) = piece.tables.get(self.replicate_item) else {
            self.piece_tables.clear();
            self.replicate_piece += 1;
            self.replicate_item = 0;
            return Ok(false);
        };
        let (source, table) = (piece.source, table.clone());
        let occurrence = self
            .piece_tables
            .iter()
            .filter(|known| *known == &table)
            .count();
        self.piece_tables.push(table.clone());
        if !self
            .seen_tables
            .iter()
            .any(|(known_source, known, known_occurrence)| {
                *known_source == source && known == &table && *known_occurrence == occurrence
            })
        {
            self.seen_tables.push((source, table.clone(), occurrence));
            self.in_summary
                .as_mut()
                .ok_or(GraphRefusal::Identity)?
                .tables
                .push(table);
        }
        self.replicate_item += 1;
        Ok(false)
    }

    /// One surface unit: merge's per-piece surface dedup, verbatim; accepted
    /// surfaces also tail the plan surfaces.
    fn replicate_surfaces(&mut self, object: PinnedObjectId) -> Result<bool, GraphRefusal> {
        let piece_idx = self.group_piece(object, self.replicate_piece)?;
        let Some(piece_idx) = piece_idx else {
            self.replicate_step = 3;
            self.replicate_piece = 0;
            self.replicate_item = 0;
            return Ok(false);
        };
        let piece = self.pieces.get(piece_idx).ok_or(GraphRefusal::Identity)?;
        let Some(surface) = piece.surfaces.get(self.replicate_item) else {
            self.piece_surfaces.clear();
            self.replicate_piece += 1;
            self.replicate_item = 0;
            return Ok(false);
        };
        let (source, surface) = (piece.source, surface.clone());
        let occurrence = self
            .piece_surfaces
            .iter()
            .filter(|known| *known == &surface)
            .count();
        self.piece_surfaces.push(surface.clone());
        if !self
            .seen_surfaces
            .iter()
            .any(|(known_source, known, known_occurrence)| {
                *known_source == source && known == &surface && *known_occurrence == occurrence
            })
        {
            self.seen_surfaces
                .push((source, surface.clone(), occurrence));
            self.output_surfaces.push(surface);
        }
        self.replicate_item += 1;
        Ok(false)
    }

    /// One skip unit: merge's per-piece skip dedup, verbatim; accepted skips
    /// land both in the module summary and at the plan tail.
    fn replicate_skips(&mut self, object: PinnedObjectId) -> Result<bool, GraphRefusal> {
        let piece_idx = self.group_piece(object, self.replicate_piece)?;
        let Some(piece_idx) = piece_idx else {
            self.replicate_step = 4;
            self.replicate_piece = 0;
            self.replicate_item = 0;
            return Ok(false);
        };
        let piece = self.pieces.get(piece_idx).ok_or(GraphRefusal::Identity)?;
        let Some(skip) = piece.skipped.get(self.replicate_item) else {
            self.piece_skip_occurrences.clear();
            self.replicate_piece += 1;
            self.replicate_item = 0;
            return Ok(false);
        };
        let (source, skip) = (piece.source, skip.clone());
        let record = (skip.subject.clone(), skip.reason.clone());
        let occurrence = *self
            .piece_skip_occurrences
            .entry(record.clone())
            .or_insert(0usize);
        if self
            .seen_skips
            .insert((source, record.0.clone(), record.1.clone(), occurrence))
        {
            self.in_summary
                .as_mut()
                .ok_or(GraphRefusal::Identity)?
                .skipped
                .push(skip.clone());
            self.output_skipped.push(skip);
        }
        *self.piece_skip_occurrences.entry(record).or_insert(0usize) += 1;
        self.replicate_item += 1;
        Ok(false)
    }

    /// One interface unit: the summary keeps the most any one source saw,
    /// never the sum across sources.
    fn replicate_interfaces(&mut self, object: PinnedObjectId) -> Result<bool, GraphRefusal> {
        let piece_idx = self.group_piece(object, self.replicate_piece)?;
        let Some(piece_idx) = piece_idx else {
            self.replicate_step = 5;
            self.replicate_piece = 0;
            self.replicate_item = 0;
            return Ok(false);
        };
        let interfaces = self
            .pieces
            .get(piece_idx)
            .ok_or(GraphRefusal::Identity)?
            .interfaces;
        let summary = self.in_summary.as_mut().ok_or(GraphRefusal::Identity)?;
        summary.interfaces = summary.interfaces.max(interfaces);
        self.replicate_piece += 1;
        Ok(false)
    }

    /// One recount unit: occurrence-deduped decoded counts for the group,
    /// fed through the shared counter.
    fn replicate_counts(&mut self, object: PinnedObjectId) -> Result<bool, GraphRefusal> {
        let piece_idx = self.group_piece(object, self.replicate_piece)?;
        let Some(piece_idx) = piece_idx else {
            self.replicate_step = 6;
            self.replicate_piece = 0;
            self.replicate_item = 0;
            return Ok(false);
        };
        let piece = self.pieces.get(piece_idx).ok_or(GraphRefusal::Identity)?;
        if let Some((name, target_object, file_offset)) =
            piece.count_targets.get(self.replicate_item)
        {
            let (name, target_object, file_offset) = (name.clone(), *target_object, *file_offset);
            self.counter
                .feed_target(&mut self.within_targets, name, target_object, file_offset);
            self.replicate_item += 1;
            return Ok(false);
        }
        let skip_idx = self.replicate_item - piece.count_targets.len();
        if let Some(skip) = piece.skipped.get(skip_idx) {
            let (source, subject, reason) =
                (piece.source, skip.subject.clone(), skip.reason.clone());
            self.counter
                .feed_skip(&mut self.within_skips, source, subject, reason);
            self.replicate_item += 1;
            return Ok(false);
        }
        self.within_targets.clear();
        self.within_skips.clear();
        self.replicate_piece += 1;
        self.replicate_item = 0;
        Ok(false)
    }

    /// One derive unit: one old slot. A slot survives exactly when its key
    /// is still yielded by the surviving sources and it was not already
    /// retired, or when it is a retained provisional seed. Surviving slots
    /// keep their content and index with retired claimers remapped away;
    /// retired slots stay in place with unchanged content, exactly like the
    /// reference extend.
    fn derive_one_slot(&mut self, old: &AttachPlan) -> Result<bool, GraphRefusal> {
        let Some(old_slot) = old.slots.get(self.derive_slot) else {
            self.phase = ConservativePlanPhase::CopyMaps;
            return Ok(false);
        };
        let index = self.derive_slot;
        let key = AttachKey::of(old_slot);
        let was_retired = old.retired_slots.contains(&index);
        let retained_provisional = !was_retired
            && old
                .provisional_get_function_list
                .get(&key)
                .is_some_and(|object| self.stable_ids.contains_key(object));
        let live = self.live.contains(&key);
        let owner = old
            .aggregate_owners
            .get(index)
            .copied()
            .ok_or(GraphRefusal::Identity)?;
        if (live || retained_provisional) && !was_retired {
            let mut slot = old_slot.clone();
            let mut ids = Vec::with_capacity(old_slot.module_ids.len());
            for id in &old_slot.module_ids {
                match self
                    .old_id_objects
                    .get(id)
                    .and_then(|object| self.stable_ids.get(object))
                {
                    Some(stable) => ids.push(*stable),
                    None if self.old_id_objects.contains_key(id) => {
                        // Retired claimer: the rebuilt plan lacks it.
                    }
                    None => ids.push(*id),
                }
            }
            slot.module_ids = ids;
            // Extend's two owner merges, verbatim.
            let owner = owner
                .merge(AggregateOwner::from_module_ids(&old_slot.module_ids))
                .merge(AggregateOwner::from_module_ids(&slot.module_ids));
            self.ambiguous_count += usize::from(owner == AggregateOwner::Ambiguous);
            self.output_slot_by_key.insert(key, index);
            self.output_owners.push(owner);
            self.output_slots.push(slot);
        } else {
            let owner = owner.merge(AggregateOwner::from_module_ids(&old_slot.module_ids));
            self.ambiguous_count += usize::from(owner == AggregateOwner::Ambiguous);
            self.output_owners.push(owner);
            self.output_slots.push(old_slot.clone());
            self.output_retired.insert(index);
            if !was_retired {
                self.retired_by_cursor.insert(index);
            }
        }
        self.derive_slot += 1;
        Ok(false)
    }

    /// One carried-map unit. Ordinals and object identities only grow, so the
    /// old maps carry over whole; provisionals and refusals survive exactly
    /// when their object does; historical module skips drop only entries
    /// provably tied to retired modules.
    fn copy_one_map_entry(&mut self, old: &AttachPlan) -> Result<bool, GraphRefusal> {
        match self.copy_stage {
            0 => {
                let next = next_after(&old.slot_ordinals, &self.copy_key);
                let Some((key, ordinals)) = next else {
                    self.copy_stage = 1;
                    self.copy_key = None;
                    return Ok(false);
                };
                self.copy_key = Some(key);
                self.output_ordinals.insert(key, ordinals);
                Ok(false)
            }
            1 => {
                let next = next_after(&old.object_identities, &self.copy_object);
                let Some((object, identity)) = next else {
                    self.copy_stage = 2;
                    self.copy_object = None;
                    return Ok(false);
                };
                self.copy_object = Some(object);
                self.output_identities.insert(object, identity);
                Ok(false)
            }
            2 => {
                let next = next_after(&old.provisional_get_function_list, &self.copy_provisional);
                let Some((key, object)) = next else {
                    self.copy_stage = 3;
                    self.copy_provisional = None;
                    return Ok(false);
                };
                self.copy_provisional = Some(key);
                if self.stable_ids.contains_key(&object) {
                    self.output_provisional.insert(key, object);
                }
                Ok(false)
            }
            3 => {
                let Some((object, skip, kind)) = old.refused_module_objects.get(self.copy_index)
                else {
                    self.copy_stage = 4;
                    self.copy_index = 0;
                    return Ok(false);
                };
                if self.stable_ids.contains_key(object) {
                    self.output_refused.push((*object, skip.clone(), *kind));
                }
                self.copy_index += 1;
                Ok(false)
            }
            4 => {
                let next = next_after(&old.slot_unnamed_reasons, &self.copy_reasons);
                let Some((key, reasons)) = next else {
                    self.copy_stage = 5;
                    self.copy_reasons = None;
                    return Ok(false);
                };
                self.copy_reasons = Some(key);
                self.output_reasons.insert(key, reasons);
                Ok(false)
            }
            _ => {
                let Some(skip) = old.modules_skipped.get(self.copy_index) else {
                    self.phase = ConservativePlanPhase::Retire;
                    self.copy_index = 0;
                    return Ok(false);
                };
                // Only refusals attributable to a retired module drop;
                // unattributed entries are evidence and stay.
                let retired_module = self.old_paths.contains(&skip.subject)
                    && !self.surviving_paths.contains(&skip.subject);
                if !retired_module {
                    self.output_modules_skipped.push(skip.clone());
                }
                self.copy_index += 1;
                Ok(false)
            }
        }
    }

    /// One retire unit: removed indices leave in ascending slot order, delta
    /// retire rows in rebuilt key order.
    fn retire_one(&mut self, old: &AttachPlan) -> Result<bool, GraphRefusal> {
        if self.retire_slot < old.slots.len() {
            if self.retired_by_cursor.contains(&self.retire_slot) {
                self.output_removed.push(self.retire_slot as u32);
            }
            self.retire_slot += 1;
            return Ok(false);
        }
        let next = next_after(&old.slot_by_key, &self.retire_key);
        match next {
            Some((key, position)) => {
                self.retire_key = Some(key);
                if self.retired_by_cursor.contains(&position) {
                    let slot = old
                        .slots
                        .get(position)
                        .ok_or(GraphRefusal::Identity)?
                        .clone();
                    self.output_retire.push(slot);
                }
                Ok(false)
            }
            None => {
                self.assemble(old);
                self.phase = ConservativePlanPhase::Ready;
                Ok(true)
            }
        }
    }

    /// Moves the derived pieces into the output plan. All moves are O(1);
    /// scalars come from the old plan or the derivation. Uncorroborated
    /// spill is exact under broad admit (broad never spills, so the rebuilt
    /// count is zero) and carried otherwise; the capture-concurrency
    /// counters, policy and scope are the old plan's, exactly as the
    /// reference extend leaves them.
    fn assemble(&mut self, old: &AttachPlan) {
        let mut out = AttachPlan::empty_like(old.admission_policy, old.admission_scope);
        out.slots = std::mem::take(&mut self.output_slots);
        out.modules = std::mem::take(&mut self.output_modules);
        out.skipped = std::mem::take(&mut self.output_skipped);
        out.modules_skipped = std::mem::take(&mut self.output_modules_skipped);
        out.refused_module_objects = std::mem::take(&mut self.output_refused);
        out.surfaces = std::mem::take(&mut self.output_surfaces);
        out.slot_by_key = std::mem::take(&mut self.output_slot_by_key);
        out.provisional_get_function_list = std::mem::take(&mut self.output_provisional);
        out.slot_ordinals = std::mem::take(&mut self.output_ordinals);
        out.slot_unnamed_reasons = std::mem::take(&mut self.output_reasons);
        out.object_identities = std::mem::take(&mut self.output_identities);
        out.retired_slots = std::mem::take(&mut self.output_retired);
        // Mirror extend's retire loop exactly: newly retired positions
        // are remembered, forgotten keys stay forgotten, and the
        // removal-only cursor consumes no clearance.
        out.retired_keys = old.retired_keys.clone();
        for position in out.retired_slots.iter() {
            if !old.retired_slots.contains(position)
                && let Some(slot) = out.slots.get(*position)
            {
                let retired_semantic = slot.descriptor_index != 0;
                remember_retired(
                    &mut out.retired_keys,
                    AttachKey::of(slot),
                    *position,
                    retired_semantic,
                );
            }
        }
        out.revivable = old.revivable.clone();
        // The derive stage copied old slots one-for-one by position,
        // so the position-keyed standard-layout basis carries over
        // unchanged; losing it would read every gated slot as
        // manifest-confirmed after the install.
        out.standard_layout_slots = old.standard_layout_slots.clone();
        out.standard_layout_evidence = old.standard_layout_evidence.clone();
        out.aggregate_owners = std::mem::take(&mut self.output_owners);
        out.entries_seen = self.entries_seen;
        out.module_ambiguous = self.ambiguous_count;
        out.vendor_interfaces = old.vendor_interfaces;
        out.interface_list = old.interface_list.clone();
        out.counter_consumed_end = old.counter_consumed_end;
        out.counter_hint = old.counter_hint;
        out.first_plan_objects = old.first_plan_objects.clone();
        out.first_plan_had_provider = old.first_plan_had_provider;
        out.uncorroborated_candidates = if self.broad_admit {
            0
        } else {
            old.uncorroborated_candidates
        };
        self.output = Some(out);
        self.delta = Some(AttachDelta {
            new: Vec::new(),
            replace: Vec::new(),
            retire: std::mem::take(&mut self.output_retire),
        });
    }
}

impl ConservativePlanCursor {
    fn drain_vec<T>(vec: &mut Vec<T>) -> bool {
        vec.pop().is_none()
    }

    fn drain_map<K: Ord, V>(map: &mut BTreeMap<K, V>) -> bool {
        map.pop_first().is_none()
    }

    fn drain_set<T: Ord>(set: &mut BTreeSet<T>) -> bool {
        set.pop_first().is_none()
    }

    // consumed by T4: installs the Ready output into the canonical plan.
    #[allow(dead_code)]
    pub(crate) fn swap_ready(
        &mut self,
        canonical: &mut AttachPlan,
    ) -> Result<InstalledPlanBacking, GraphRefusal> {
        if self.phase == ConservativePlanPhase::Cancelled {
            return Err(GraphRefusal::Cancelled);
        }
        if self.phase != ConservativePlanPhase::Ready {
            return Err(GraphRefusal::Identity);
        }
        let mut output = self.output.take().ok_or(GraphRefusal::Identity)?;
        std::mem::swap(&mut output, canonical);
        self.old = Some(output);
        self.phase = ConservativePlanPhase::Installed;
        Ok(InstalledPlanBacking {
            output: self.storage.take(),
            header: None,
        })
    }

    // consumed by T4: drops derived leaves one per credit after install or refusal.
    #[allow(dead_code)]
    pub(crate) fn reclaim(&mut self, work: usize) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        if self.phase == ConservativePlanPhase::Reclaimed {
            return Ok(GraphStep::Ready);
        }
        self.phase = ConservativePlanPhase::Reclaim;
        for _ in 0..work {
            if self.reclaim_one() {
                self.phase = ConservativePlanPhase::Reclaimed;
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }

    // consumed by T4: abandons the derivation; drops nothing.
    #[allow(dead_code)]
    pub(crate) fn cancel(&mut self) {
        self.phase = ConservativePlanPhase::Cancelled;
    }

    /// One reclaim leaf. Returns `true` once nothing remains.
    fn reclaim_one(&mut self) -> bool {
        match self.reclaim_step {
            0 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.slots),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            1 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.modules),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            2 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.skipped),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            3 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.modules_skipped),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            4 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.surfaces),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            5 => {
                if let Some(plan) = self.output.as_mut().or(self.old.as_mut()) {
                    plan.aggregate_owners = Vec::new();
                }
                self.reclaim_step += 1;
                false
            }
            6 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_map(&mut plan.slot_by_key),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            7 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_set(&mut plan.retired_slots),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            8 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => {
                        Self::drain_map(&mut plan.slot_ordinals)
                            & Self::drain_map(&mut plan.slot_unnamed_reasons)
                    }
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            9 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_map(&mut plan.object_identities),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            10 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_map(&mut plan.provisional_get_function_list),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            11 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.refused_module_objects),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            12 => {
                if let Some(plan) = self.output.as_mut().or(self.old.as_mut()) {
                    plan.interface_list = String::new();
                }
                self.output = None;
                self.old = None;
                self.reclaim_step += 1;
                false
            }
            13 => {
                if Self::drain_vec(&mut self.output_slots) {
                    self.reclaim_step += 1;
                }
                false
            }
            14 => {
                if Self::drain_vec(&mut self.output_modules) {
                    self.reclaim_step += 1;
                }
                false
            }
            15 => {
                if Self::drain_vec(&mut self.output_skipped) {
                    self.reclaim_step += 1;
                }
                false
            }
            16 => {
                if Self::drain_vec(&mut self.output_modules_skipped) {
                    self.reclaim_step += 1;
                }
                false
            }
            17 => {
                if Self::drain_vec(&mut self.output_surfaces) {
                    self.reclaim_step += 1;
                }
                false
            }
            18 => {
                self.output_owners = Vec::new();
                self.reclaim_step += 1;
                false
            }
            19 => {
                if Self::drain_map(&mut self.output_slot_by_key) {
                    self.reclaim_step += 1;
                }
                false
            }
            20 => {
                if Self::drain_set(&mut self.output_retired) {
                    self.reclaim_step += 1;
                }
                false
            }
            21 => {
                if Self::drain_map(&mut self.output_ordinals)
                    & Self::drain_map(&mut self.output_reasons)
                {
                    self.reclaim_step += 1;
                }
                false
            }
            22 => {
                if Self::drain_map(&mut self.output_identities) {
                    self.reclaim_step += 1;
                }
                false
            }
            23 => {
                if Self::drain_map(&mut self.output_provisional) {
                    self.reclaim_step += 1;
                }
                false
            }
            24 => {
                if Self::drain_vec(&mut self.output_refused) {
                    self.reclaim_step += 1;
                }
                false
            }
            25 => {
                match self.delta.as_mut() {
                    Some(delta) => {
                        if delta.retire.pop().is_none() {
                            delta.new = Vec::new();
                            delta.replace = Vec::new();
                            self.delta = None;
                            self.reclaim_step += 1;
                        }
                    }
                    None => self.reclaim_step += 1,
                }
                false
            }
            26 => {
                self.output_removed = Vec::new();
                self.reclaim_step += 1;
                false
            }
            27 => {
                if Self::drain_vec(&mut self.output_retire) {
                    self.reclaim_step += 1;
                }
                false
            }
            28 => {
                if Self::drain_set(&mut self.live) {
                    self.reclaim_step += 1;
                }
                false
            }
            29 => {
                if Self::drain_vec(&mut self.pieces) {
                    self.reclaim_step += 1;
                }
                false
            }
            30 => {
                if Self::drain_map(&mut self.groups) {
                    self.reclaim_step += 1;
                }
                false
            }
            31 => {
                self.group_order = Vec::new();
                self.reclaim_step += 1;
                false
            }
            32 => {
                if Self::drain_vec(&mut self.manifest_orphaned) {
                    self.reclaim_step += 1;
                }
                false
            }
            33 => {
                if Self::drain_vec(&mut self.old_modules) {
                    self.reclaim_step += 1;
                }
                false
            }
            34 => {
                if Self::drain_map(&mut self.old_id_objects) {
                    self.reclaim_step += 1;
                }
                false
            }
            35 => {
                if Self::drain_set(&mut self.old_objects) {
                    self.reclaim_step += 1;
                }
                false
            }
            36 => {
                if Self::drain_set(&mut self.old_paths) {
                    self.reclaim_step += 1;
                }
                false
            }
            37 => {
                if Self::drain_set(&mut self.surviving_paths) {
                    self.reclaim_step += 1;
                }
                false
            }
            38 => {
                if Self::drain_map(&mut self.stable_ids) {
                    self.reclaim_step += 1;
                }
                false
            }
            39 => {
                if Self::drain_set(&mut self.retired_by_cursor) {
                    self.reclaim_step += 1;
                }
                false
            }
            40 => {
                let done = match self.in_summary.as_mut() {
                    Some(summary) => {
                        if summary.tables.pop().is_none() {
                            summary.skipped.pop().is_none()
                        } else {
                            false
                        }
                    }
                    None => true,
                };
                if done {
                    self.in_summary = None;
                    self.reclaim_step += 1;
                }
                false
            }
            41 => {
                if Self::drain_vec(&mut self.piece_surfaces) {
                    self.reclaim_step += 1;
                }
                false
            }
            42 => {
                if Self::drain_vec(&mut self.seen_surfaces) {
                    self.reclaim_step += 1;
                }
                false
            }
            43 => {
                self.piece_tables = Vec::new();
                self.seen_tables = Vec::new();
                self.reclaim_step += 1;
                false
            }
            44 => {
                if Self::drain_map(&mut self.piece_skip_occurrences) {
                    self.reclaim_step += 1;
                }
                false
            }
            45 => {
                if Self::drain_set(&mut self.seen_skips) {
                    self.reclaim_step += 1;
                }
                false
            }
            46 => {
                if Self::drain_set(&mut self.counter.targets) {
                    self.reclaim_step += 1;
                }
                false
            }
            47 => {
                if Self::drain_set(&mut self.counter.skips) {
                    self.reclaim_step += 1;
                }
                false
            }
            48 => {
                if Self::drain_map(&mut self.within_targets) {
                    self.reclaim_step += 1;
                }
                false
            }
            49 => {
                if Self::drain_map(&mut self.within_skips) {
                    self.reclaim_step += 1;
                }
                false
            }
            _ => {
                self.storage.take();
                true
            }
        }
    }
}

/// Upper-bound label bytes for one manifest surface summary, read from the
/// source records without allocating.
// consumed by T4: used only by the cursor measure phase.
#[allow(dead_code)]
fn manifest_surface_label_bytes(
    surface: &p11scope_manifest::manifest::SurfaceRecord,
) -> (usize, usize, usize) {
    let source = match &surface.source {
        SurfaceSource::LegacyFunctionList => "legacy_function_list".len(),
        SurfaceSource::Interface { .. } => 48,
    };
    let walk = match &surface.walk {
        WalkOutcome::Unreadable { detail } => detail.len().checked_add(16),
        _ => Some(16),
    };
    let acquisition = match &surface.acquisition {
        Acquisition::Error { detail } => detail.len().checked_add(16),
        _ => Some(16),
    };
    (
        source,
        walk.unwrap_or(usize::MAX),
        acquisition.unwrap_or(usize::MAX),
    )
}

#[cfg(test)]
mod decoded_occurrence_count_tests;
#[cfg(test)]
pub(crate) mod tests;
