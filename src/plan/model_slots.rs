//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/plan.rs

#![expect(
    clippy::disallowed_fields,
    reason = "what serde derives here reads the fields that others may only show"
)]

use super::*;
use p11scope_file_functions::standard_name_of;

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
/// `discovery[].objects[]` identifies it. File facts only. The device and inode
/// are for the output: a file goes on under other numbers when a container ends,
/// so two of these are equal by identity and digest.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TargetObject {
    pub dev: (u64, u64),
    pub ino: u64,
    pub sha256: Option<String>,
    #[serde(skip)]
    pub identity: crate::discovery::identity::KernelFileIdentity,
}

impl PartialEq for TargetObject {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity && self.sha256 == other.sha256
    }
}

impl Eq for TargetObject {}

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
pub(super) fn drop_transparent_unknown(names: &mut Vec<String>) {
    if names.len() > 1 {
        names.retain(|name| name != UNKNOWN_FUNCTION_NAME);
        let mut claims = names.drain(..).map(|name| (name, false)).collect();
        one_name_per_function(&mut claims);
        names.extend(claims.into_keys());
    }
}

/// Several spellings of one function (`C_Sign`, `NSC_Sign`) are one name,
/// the standard one, with the right that any of them has. A spelling that
/// stands alone stays as the file has it.
pub(super) fn one_name_per_function(claims: &mut BTreeMap<String, bool>) {
    let shared = |name: &String| {
        let standard = standard_name_of(name)?;
        let mut others = claims.keys().filter(|other| *other != name);
        others
            .any(|other| standard_name_of(other) == Some(standard))
            .then(|| (name.clone(), standard))
    };
    let spellings: Vec<_> = claims.keys().filter_map(shared).collect();
    for (name, standard) in spellings {
        if let Some(authorized) = claims.remove(&name) {
            *claims.entry(standard.to_string()).or_insert(false) |= authorized;
        }
    }
}
