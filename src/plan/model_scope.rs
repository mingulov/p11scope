//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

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
pub(super) const LARGEST_STANDARD_TABLE_ENTRIES: usize = 104;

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

pub(super) fn acquisition_label(a: &Acquisition) -> String {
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
