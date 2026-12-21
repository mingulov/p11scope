//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! H9 operation/key delivery and presentation: the ONE immutable
//! projection and its three consumers' shared contract.
//!
//! [`ObjectObservations`] is the frozen `object_observations`
//! section (version 1) of `p11scope/inventory/v1`: status, sessions,
//! objects, proved-key aggregates, unknown-key summaries, gaps and
//! budgets. JSON, JSONL and the dashboard render from this type
//! only — never from live reducers, friendly labels or raw tails.
//! The frozen consumer contract is
//! `docs/schema/inventory-v1-object-observations.schema.json`; the
//! hand-reviewed populated example is
//! `tests/fixtures/key-operations/object-observations.json`.
//!
//! The producer mapping ([`producer::commit`]) is staged behind the
//! live-loop carry (test-gated): production owns no Joint evidence
//! yet, so production captures [`ObjectObservations::unavailable`]
//! with a finite reason. The publisher, the renderers and the frozen
//! key/enum tables ship ungated: they process unavailable sections
//! today and populated ones once the driver lands.

mod json;
pub(crate) use json::*;

/// Frozen retained key-operation row bound (H9 §91): history is
/// never evicted; N+1 refuses with PARTIAL coverage. Lives here
/// (ungated) so production budgets name the same bound the staged
/// reducer enforces.
pub(crate) const KEY_OP_ROW_CAPACITY: usize = 65_536;

/// Frozen section version. Consumers reject unknown versions.
pub(crate) const OBSERVATIONS_VERSION: u8 = 1;
/// H9 section version 2: v1 plus the KEM role/creation labels. The
/// renderer emits v2 only when KEM content is present; v1 output is
/// byte-stable.
pub(crate) const OBSERVATIONS_VERSION_V2: u8 = 2;
/// Section version 3: v2 vocabulary plus the `unattributed`
/// counters. The renderer emits v3 only when at least one count is
/// nonzero; fully attributed output stays byte-stable v1/v2.
pub(crate) const OBSERVATIONS_VERSION_V3: u8 = 3;
/// Section version 4: v3 vocabulary plus the `unknown` metadata
/// label on per-key rows (DEMO-4 late attach: a first-observed key
/// whose type/size were never established in the observed window).
/// The renderer emits v4 only when such a row is present; the
/// `unattributed` key is then always present (possibly empty).
pub(crate) const OBSERVATIONS_VERSION_V4: u8 = 4;
/// Section version 5 (F16, 7.05 PQC): v4 vocabulary plus the
/// eighteen PQC parameter-set labels and the `parameter_set` key in
/// the requested/established/query metadata blocks. The renderer
/// emits v5 exactly when PQC content is present; v1–v4 output stays
/// byte-stable.
pub(crate) const OBSERVATIONS_VERSION_V5: u8 = 5;
/// Section version 6 (R2 new-site): v5 vocabulary plus the HKDF and
/// generic-secret size labels, the Montgomery/Edwards curve labels,
/// the CKK_HKDF key-type code, the 12/48 value lengths and the new
/// curve names. The renderer emits v6 exactly when such content is
/// present; v1–v5 output stays byte-stable.
pub(crate) const OBSERVATIONS_VERSION_V6: u8 = 6;
/// Section version 7 (keymeta inferred keys): v6 vocabulary plus the
/// `inferred_family`/`inferred_size` row keys. The renderer emits v7
/// exactly when a row carries non-blank inferred content or a
/// v7-only gap does; v1–v6 output stays byte-stable.
pub(crate) const OBSERVATIONS_VERSION_V7: u8 = 7;
/// Section version 9 (unknown-row mechanism detail, same-thread
/// nested re-entry): v7 vocabulary plus the `mechanisms` key on
/// unknown-key rows (by-number terminal counts per observed
/// mechanism id), the `unknown_mechanism_rows_refused` gap, and the
/// `same_thread_nested` unknown-key and gap reasons. Version 8 is
/// taken by the separate Task 7 provider section (shared allocator,
/// spec §10.1). The renderer emits v9 exactly when an unknown row
/// carries v9-only content or a v9-only gap does; v1–v7 output stays
/// byte-stable. The nested terminal never binds its inner call to
/// a key.
pub(crate) const OBSERVATIONS_VERSION_V9: u8 = 9;
/// The named reason an unseen metadata field carries at v6 when its
/// creation template carried more than the eight observed cells
/// (controller KEYMETA-T1 rulings 2026-11-16, ruling 2). The closed
/// reason vocabulary has four members (fix round 4 adds the
/// partly-read reason); every other field carries null.
pub(crate) const TRUNCATED_TEMPLATE_REASON: &str =
    "template truncated (first 8 attributes captured)";
/// The named reason a seen-but-unclassifiable metadata field carries
/// at v6: the kind appeared in the retained window with a value
/// outside the approved finite set (or an unavailable, malformed or
/// size-only cell). Never the truncation reason, which is reserved
/// for fields never seen.
pub(crate) const UNSUPPORTED_TEMPLATE_VALUE_REASON: &str =
    "template value outside approved finite set";
/// The named reason an Edwards/Montgomery curve field carries at v6
/// when its key type stays unlabeled: the established curve is
/// mismatched for the key type, or no curve was established on a
/// complete template (controller KEYMETA-T1 rulings 2026-11-16,
/// ruling 1). Only created objects whose own template was seen
/// carry it, never the private half of a keypair (fix round 4).
/// On truncated templates the truncation reason keeps precedence
/// for unseen curves.
pub(crate) const CURVE_UNUSABLE_REASON: &str = "curve unusable for key type";
/// The named reason an unseen metadata field carries at v6 when its
/// creation template was only partly read (fix round 4): the wire
/// HEADER_READ_FAILURE or INVALID_SPAN bit. Observed cells still
/// promote; unseen fields name this reason, which keeps precedence
/// over truncation.
pub(crate) const PARTLY_READ_TEMPLATE_REASON: &str = "template partly read";
/// The metadata label of a first-observed key at use: its identity
/// and counts are proved, its type/size are not (first seen before
/// attach). Frozen v4 vocabulary; never a guessed label.
pub(crate) const METADATA_UNKNOWN: &str = "unknown";

/// Finite not-attributed reasons, in publication order. Each counts
/// calls that carry no per-key row, with the reason no key could be
/// proved (`started_before_attach`: direct reductions on a feed
/// registered without a witnessed birth). Counts and reason names
/// only — never handles, labels, or payloads.
pub(crate) const UNATTRIBUTED_REASONS: [&str; 7] = [
    "started_before_attach",
    "record_lost",
    "foreign_or_unproven_caller",
    "session_state_lost",
    "watchdog_no_progress",
    "unmodelled_call_shape",
    "proof_refused_fallback",
];

/// Frozen machine reasons. `none` only when populated.
/// `journal_unavailable` (OD33/R-50) names the v0.5.0 world: no journal
/// producer is linked, so no key-operation feed exists;
/// `bootstrap_unavailable` keeps its 0.6.0 meaning (linked, no birth
/// yet); `live_joint_feed_absent` names retained folded-Joint
/// evidence with no live Joint feed (partial, never unavailable).
pub(crate) const REASON_LABELS: [&str; 10] = [
    "none",
    "bootstrap_unavailable",
    "journal_unavailable",
    "live_joint_feed_absent",
    "proof_refused_fallback",
    "authority_lost",
    "row_budget_exhausted",
    "publication_budget_exhausted",
    "serialization_refused",
    "sink_failed",
];

/// Frozen contract tables for the exact-key/enum tests: the Rust
/// mirror of the schema file. Test-gated (the schema file is the
/// production contract artifact); the contract test pins these
/// tables key-for-key against the schema and the golden.
#[cfg(test)]
pub(crate) mod contract;

/// Gap rows carried per publication before `suppressed` counts.
pub(crate) const GAPS_CAPACITY: usize = 256;

/// Publication status: object authority, never S1 health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObsStatus {
    // Guarded (N1): constructed by the guarded commit once Joint
    // evidence exists; unreachable while feeds stay S1Only.
    Populated,
    Partial,
    Stale,
    Unavailable,
}

impl ObsStatus {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Populated => "populated",
            Self::Partial => "partial",
            Self::Stale => "stale",
            Self::Unavailable => "unavailable",
        }
    }
}

/// One metadata field: frozen status plus the retained observation
/// (u16 scalar or finite curve name — never key material). Exactly
/// one of `scalar` / `curve` applies per field kind. `source` names
/// the proof behind an established value (`query` or
/// `creation_success`); it renders only at section version 6+ and is
/// `None` for every other state. `reason` names why a field stays
/// unknown — or, for a mismatched Edwards/Montgomery curve, why its
/// key type stays unlabeled (the closed three-member vocabulary); it
/// renders only at v6+ and is `None` for every other field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MetadataField {
    pub status: &'static str,
    pub scalar: Option<u16>,
    pub curve: Option<&'static str>,
    pub source: Option<&'static str>,
    pub reason: Option<&'static str>,
}

/// The seven fixed metadata slots, requested or established. The
/// `parameter_set` slot renders only at v5+ (see
/// [`observations_version`]); v1–v4 sections carry the six frozen keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MetadataBlock {
    pub class: MetadataField,
    pub key_type: MetadataField,
    pub token: MetadataField,
    pub value_len: MetadataField,
    pub modulus_bits: MetadataField,
    pub ec_params: MetadataField,
    pub parameter_set: MetadataField,
}

/// One query outcome per field (latest status, not validity). The
/// `parameter_set` outcome renders only at v5+.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QueriesBlock {
    pub class: &'static str,
    pub key_type: &'static str,
    pub token: &'static str,
    pub value_len: &'static str,
    pub modulus_bits: &'static str,
    pub ec_params: &'static str,
    pub parameter_set: &'static str,
}

/// Whether a `metadata_at_use`/object label is one of the eighteen
/// F16 PQC parameter-set labels. The single version trigger behind
/// v5 sections; the contract test pins agreement with
/// `contract::METADATA_LABELS_V5`.
pub(crate) fn is_pqc_metadata_label(label: &str) -> bool {
    matches!(
        label,
        "ml_dsa_44"
            | "ml_dsa_65"
            | "ml_dsa_87"
            | "ml_kem_512"
            | "ml_kem_768"
            | "ml_kem_1024"
            | "slh_dsa_sha2_128s"
            | "slh_dsa_shake_128s"
            | "slh_dsa_sha2_128f"
            | "slh_dsa_shake_128f"
            | "slh_dsa_sha2_192s"
            | "slh_dsa_shake_192s"
            | "slh_dsa_sha2_192f"
            | "slh_dsa_shake_192f"
            | "slh_dsa_sha2_256s"
            | "slh_dsa_shake_256s"
            | "slh_dsa_sha2_256f"
            | "slh_dsa_shake_256f"
    )
}

/// Whether a `metadata_at_use`/object label is one of the sixteen
/// R2 new-site labels. Part of the version trigger behind v6
/// sections; the contract test pins agreement with
/// `contract::METADATA_LABELS_V6`.
pub(crate) fn is_newsite_metadata_label(label: &str) -> bool {
    matches!(
        label,
        "x25519"
            | "x448"
            | "ed25519"
            | "ed448"
            | "hkdf_96"
            | "hkdf_128"
            | "hkdf_192"
            | "hkdf_256"
            | "hkdf_384"
            | "hkdf_other"
            | "generic_96"
            | "generic_128"
            | "generic_192"
            | "generic_256"
            | "generic_384"
            | "generic_other"
    )
}

/// Whether an `ec_params` block curve name is one of the four R2
/// new-site names. Part of the version trigger behind v6 sections.
pub(crate) fn is_newsite_curve_name(name: &str) -> bool {
    matches!(name, "x25519" | "x448" | "ed25519" | "ed448")
}

/// One session row: public id, origin, status. No instance: the
/// model is capture-wide; instance attribution lives on key rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionRow {
    pub session: u64,
    pub origin: &'static str,
    pub status: &'static str,
}

/// One object row: origin, birth interval, lifetime, attribution,
/// requested/established metadata with statuses, and explicitly
/// named successful-reference counters — never distinct keys,
/// completed operations or physical token inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ObjectRow {
    pub object: u64,
    pub session: u64,
    pub origin: &'static str,
    pub creation: Option<&'static str>,
    pub birth: Option<(u64, u64)>,
    pub lifetime: &'static str,
    pub lifetime_reason: Option<&'static str>,
    pub attribution: &'static str,
    pub attribution_reason: Option<&'static str>,
    pub requested: MetadataBlock,
    pub established: MetadataBlock,
    pub queries: QueriesBlock,
    pub label: Option<&'static str>,
    pub successful_references: u64,
    pub successful_key_references: u64,
    pub accessing_sessions: u64,
    /// The creation template carried more than the eight observed
    /// cells. Internal only (JSON carries the per-field reasons):
    /// feeds the `-v` truncation count and the v6 trigger.
    pub creation_truncated: bool,
}

/// The one secondary association role (H9 §82): [`KeyAggRow`]s
/// carrying it stand beside the primary's row, never
/// double-counted in operation tallies. Must stay an element of
/// the frozen role vocabulary (asserted against `contract` in
/// tests).
pub(crate) const SECONDARY_ROLE: &str = "wrapped_object";

/// One proved-key aggregate row: associations for one
/// (instance, object, category, role, metadata_at_use) key. Role
/// rows count associations; the equation
/// `started = completed + failed + cancelled + unknown + active +
/// key_join_lost` holds per row before counter saturation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyAggRow {
    pub instance: String,
    pub object: u64,
    pub category: &'static str,
    pub role: &'static str,
    pub metadata_at_use: &'static str,
    pub unit: &'static str,
    pub started: u64,
    pub completed: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub unknown: u64,
    pub active: u64,
    pub key_join_lost: u64,
    /// v7 inferred keys (§10.2): `Some` on every proved row of a v7
    /// section (blank states render unknown), `None` below v7, so
    /// v1–v6 rows keep the frozen 13 keys byte-stable.
    pub inferred: Option<crate::semantics_key_use::RowInference>,
    /// Frozen key-type evidence at use (keymeta §4.5 left side):
    /// `true` when any contributing receipt's join-time snapshot
    /// established a key type, even without a combined label (an
    /// established combined label implies its type). Internal only:
    /// feeds the text split between typeless and type-only
    /// `unknown` rows; JSON carries no such key.
    pub type_established: bool,
}

/// One capture-wide unknown-key summary row: terminals partitioned
/// here once per primary operation role. Starts are never
/// fabricated into the unknown bucket: there is no `started`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnknownAggRow {
    pub category: &'static str,
    pub reason: &'static str,
    pub unit: &'static str,
    pub completed: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub unknown: u64,
    pub active: u64,
    /// By-number mechanism detail (v9): terminals partitioned here
    /// per observed mechanism id, sorted by id. Mechanism-less
    /// terminals (orphan ends, unreadable ids) keep no entry: the
    /// row counters stay exact while this breakdown covers
    /// mechanism-bearing terminals only.
    pub mechanisms: Vec<UnknownMechCount>,
}

/// One unknown-row mechanism entry: the numeric mechanism id plus
/// the terminals partitioned into its row with that id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnknownMechCount {
    pub mechanism: u64,
    pub terminals: u64,
}

/// One not-attributed counter: how many calls (or first-observed
/// sessions) carry no per-key row, and the finite reason why no key
/// could be proved for them. Attributed rows are never guessed
/// into existence to avoid this counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnattributedRow {
    pub reason: &'static str,
    pub count: u64,
}

/// One gap row: model loss facts plus key-side scope facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GapRow {
    pub subject: &'static str,
    pub reason: &'static str,
    pub repeats: u64,
}

/// Publication budgets: row/cardinality counters plus the measured
/// encoding size. Pool fields stay false/none until a reviewed pool
/// ships with a schema update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ObsBudgets {
    pub key_limit: usize,
    pub key_occupied: usize,
    pub key_refused: u64,
    pub object_limit: usize,
    pub object_occupied: usize,
    pub object_refused: u64,
    pub unknown_occupied: usize,
    pub encoded_bytes: usize,
}

/// The ONE immutable key-operation projection: owned, sorted,
/// revision-tagged. Built by [`producer::commit`] (staged) or
/// [`Self::unavailable`] (production today); every consumer reads
/// only this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObjectObservations {
    pub revision: u64,
    pub status: ObsStatus,
    pub reason: &'static str,
    pub sessions: Vec<SessionRow>,
    pub objects: Vec<ObjectRow>,
    pub key_operations: Vec<KeyAggRow>,
    pub unknown_key_operations: Vec<UnknownAggRow>,
    pub unattributed: Vec<UnattributedRow>,
    pub gaps: Vec<GapRow>,
    pub gaps_suppressed: u64,
    pub budgets: ObsBudgets,
}

impl ObjectObservations {
    /// The honest no-evidence publication: no Joint facts exist, so
    /// sessions/objects/rows are empty and S1 is unaffected. The
    /// reason is finite (`journal_unavailable` in production v0.5.0,
    /// whose lanes link no journal producer), never an empty
    /// successful projection.
    pub(crate) fn unavailable(revision: u64, reason: &'static str) -> Self {
        debug_assert!(
            REASON_LABELS.contains(&reason),
            "unavailable reasons are frozen"
        );
        let mut observations = Self {
            revision,
            status: ObsStatus::Unavailable,
            reason,
            sessions: Vec::new(),
            objects: Vec::new(),
            key_operations: Vec::new(),
            unknown_key_operations: Vec::new(),
            unattributed: Vec::new(),
            gaps: Vec::new(),
            gaps_suppressed: 0,
            budgets: ObsBudgets {
                key_limit: KEY_OP_ROW_CAPACITY,
                key_occupied: 0,
                key_refused: 0,
                object_limit: crate::semantics_objects::ObjectLimits::policy().object_records,
                object_occupied: 0,
                object_refused: 0,
                unknown_occupied: 0,
                encoded_bytes: 0,
            },
        };
        observations.budgets.encoded_bytes = measure(&observations);
        observations
    }

    /// Add `count` to one finite not-attributed reason, keeping the
    /// frozen publication order, and re-measure so the published
    /// byte count stays self-consistent. Zero adds nothing.
    pub(crate) fn add_unattributed(&mut self, reason: &'static str, count: u64) {
        debug_assert!(
            UNATTRIBUTED_REASONS.contains(&reason),
            "unattributed reasons are frozen"
        );
        if count == 0 {
            return;
        }
        if let Some(row) = self
            .unattributed
            .iter_mut()
            .find(|row| row.reason == reason)
        {
            row.count = row.count.saturating_add(count);
        } else {
            self.unattributed.push(UnattributedRow { reason, count });
        }
        self.unattributed.sort_by_key(|row| {
            UNATTRIBUTED_REASONS
                .iter()
                .position(|known| *known == row.reason)
                .unwrap_or(usize::MAX)
        });
        self.budgets.encoded_bytes = measure(self);
    }
}

/// The publication gate: admits one candidate revision per call,
/// retaining the last complete publication when a new revision
/// cannot publish. Admission is by measured encoding bytes against
/// an injected limit (`None` until a reviewed pool freezes one:
/// admit all). A refused candidate never replaces the retained
/// publication; the retained rows are relabeled `stale` in place
/// (no new snapshot allocation) with the staleness cause, while
/// their budgets keep the content's partiality visible.
#[derive(Debug, Default)]
pub(crate) struct ObservationPublisher {
    last: Option<ObjectObservations>,
    byte_limit: Option<usize>,
}

impl ObservationPublisher {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// A publisher with an injected byte bound (N/N+1 twins): the
    /// production bound awaits the reviewed pool decision.
    #[cfg(test)]
    pub(crate) fn with_byte_limit(limit: usize) -> Self {
        Self {
            last: None,
            byte_limit: Some(limit),
        }
    }

    pub(crate) fn publication(&self) -> Option<&ObjectObservations> {
        self.last.as_ref()
    }

    /// Publish one candidate: admit it, or retain the last complete
    /// publication relabeled `stale`. With no retained publication
    /// and an over-budget first candidate, publish the pre-reserved
    /// negative (unavailable + cause, no rows, no big allocation).
    /// Returns the current publication.
    pub(crate) fn publish(&mut self, candidate: ObjectObservations) -> &ObjectObservations {
        let over_budget = self
            .byte_limit
            .is_some_and(|limit| candidate.budgets.encoded_bytes > limit);
        if !over_budget {
            self.last = Some(candidate);
            return self.last.as_ref().expect("just published");
        }
        if self.last.is_none() {
            self.last = Some(ObjectObservations::unavailable(
                candidate.revision,
                "publication_budget_exhausted",
            ));
        } else if let Some(retained) = self.last.as_mut() {
            retained.status = ObsStatus::Stale;
            retained.reason = "publication_budget_exhausted";
        }
        self.last.as_ref().expect("retained or just published")
    }

    /// Record a sink failure after a populated revision: the retained
    /// publication goes `stale` in place (no new snapshot), keeping
    /// its rows as history. Unavailable publications have no rows to
    /// stale and stay unchanged. Staged: production stream-error
    /// wiring needs stream-error review (carry).
    #[cfg(test)]
    pub(crate) fn note_sink_failed(&mut self) {
        let Some(retained) = self.last.as_mut() else {
            return;
        };
        if retained.status == ObsStatus::Unavailable {
            return;
        }
        retained.status = ObsStatus::Stale;
        retained.reason = "sink_failed";
    }
}

/// The staged producer mapping: typed reducers in, immutable
/// projection out. Test-gated with the feed driver and reducer
/// (live-loop carry); ungate with them. Every vocabulary map is
/// exhaustive over its source enum, so the compiler pins the frozen
/// sets; the contract tests pin keys, enums, equations and orders.
/// Guarded (N1): capture commits only from retained Joint evidence;
/// without it the section stays unavailable, exactly as before.
pub(crate) mod producer;
