//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/key_operation_projection.rs

/// Frozen top-level section keys, in contract order.
pub(crate) const SECTION_KEYS: [&str; 10] = [
    "version",
    "revision",
    "status",
    "reason",
    "sessions",
    "objects",
    "key_operations",
    "unknown_key_operations",
    "gaps",
    "budgets",
];

/// Frozen publication statuses (H9 §76).
pub(crate) const STATUS_LABELS: [&str; 4] = ["populated", "partial", "stale", "unavailable"];

pub(crate) const SESSION_ROW_KEYS: [&str; 3] = ["session", "origin", "status"];
pub(crate) const SESSION_ORIGINS: [&str; 2] = ["opened", "first_observed"];
pub(crate) const SESSION_STATUSES: [&str; 3] = ["live", "closed", "lost"];

pub(crate) const OBJECT_ROW_KEYS: [&str; 16] = [
    "object",
    "session",
    "origin",
    "creation",
    "birth",
    "lifetime",
    "lifetime_reason",
    "attribution",
    "attribution_reason",
    "requested",
    "established",
    "queries",
    "label",
    "successful_references",
    "successful_key_references",
    "accessing_sessions",
];
pub(crate) const OBJECT_ORIGINS: [&str; 2] = ["created", "first_observed"];
pub(crate) const CREATION_LABELS: [&str; 6] = [
    "create",
    "copy",
    "generate",
    "generate_pair",
    "derive",
    "unwrap",
];
/// H9 section v2 creation vocabulary: v1 plus the two KEM
/// families. v1 stays frozen; v2 sections carry these.
pub(crate) const CREATION_LABELS_V2: [&str; 8] = [
    "create",
    "copy",
    "generate",
    "generate_pair",
    "derive",
    "unwrap",
    "encapsulate",
    "decapsulate",
];
pub(crate) const BIRTH_KEYS: [&str; 2] = ["start_ns", "end_ns"];
pub(crate) const LIFETIME_LABELS: [&str; 4] = ["live", "destroyed", "access_ended", "retired"];
pub(crate) const ATTRIBUTION_LABELS: [&str; 2] = ["valid", "downgraded"];

pub(crate) const METADATA_KEYS: [&str; 6] = [
    "class",
    "key_type",
    "token",
    "value_len",
    "modulus_bits",
    "ec_params",
];
/// H9 section v5 metadata block keys (F16, 7.05 PQC): the six
/// frozen keys plus `parameter_set`. Pins both the
/// requested/established blocks and the query block.
pub(crate) const METADATA_KEYS_V5: [&str; 7] = [
    "class",
    "key_type",
    "token",
    "value_len",
    "modulus_bits",
    "ec_params",
    "parameter_set",
];
pub(crate) const FIELD_KEYS: [&str; 2] = ["status", "value"];
/// H9 section v6 metadata field keys (R2 new-site + keymeta
/// §6/K5 + the truncation reason): status/value plus the
/// per-field `source` and `reason`.
pub(crate) const FIELD_KEYS_V6: [&str; 4] = ["status", "value", "source", "reason"];
pub(crate) const FIELD_STATUSES: [&str; 4] = ["unknown", "value", "conflict", "invalidated"];
pub(crate) const QUERY_STATUSES: [&str; 7] = [
    "not_queried",
    "established",
    "unavailable",
    "size_only",
    "unsupported",
    "malformed",
    "excluded",
];
pub(crate) const CURVE_LABELS: [&str; 3] = ["secp256r1", "secp384r1", "secp521r1"];
/// H9 section v6 curve vocabulary (R2 new-site): the three NIST
/// names plus the Montgomery/Edwards names.
pub(crate) const CURVE_LABELS_V6: [&str; 7] = [
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "x25519",
    "x448",
    "ed25519",
    "ed448",
];

/// Frozen metadata-at-use labels: established RSA modulus bits, AES
/// value length in bits, EC finite curve. (R2 new-site: complete
/// finite creation templates establish on success, so these labels
/// now cover promoted facts too; incomplete requested triples
/// still never label.)
pub(crate) const METADATA_LABELS: [&str; 12] = [
    "rsa_1024",
    "rsa_2048",
    "rsa_3072",
    "rsa_4096",
    "rsa_other",
    "aes_128",
    "aes_192",
    "aes_256",
    "aes_other",
    "ec_p256",
    "ec_p384",
    "ec_p521",
];

/// H9 section v4 metadata vocabulary: the 12 established labels
/// plus `unknown` (a first-observed key whose type/size were
/// never established in the observed window).
pub(crate) const METADATA_LABELS_V4: [&str; 13] = [
    "rsa_1024",
    "rsa_2048",
    "rsa_3072",
    "rsa_4096",
    "rsa_other",
    "aes_128",
    "aes_192",
    "aes_256",
    "aes_other",
    "ec_p256",
    "ec_p384",
    "ec_p521",
    "unknown",
];

/// H9 section v5 metadata vocabulary (F16, 7.05 PQC): the v4
/// labels plus the eighteen PQC parameter-set labels.
pub(crate) const METADATA_LABELS_V5: [&str; 31] = [
    "rsa_1024",
    "rsa_2048",
    "rsa_3072",
    "rsa_4096",
    "rsa_other",
    "aes_128",
    "aes_192",
    "aes_256",
    "aes_other",
    "ec_p256",
    "ec_p384",
    "ec_p521",
    "unknown",
    "ml_dsa_44",
    "ml_dsa_65",
    "ml_dsa_87",
    "ml_kem_512",
    "ml_kem_768",
    "ml_kem_1024",
    "slh_dsa_sha2_128s",
    "slh_dsa_shake_128s",
    "slh_dsa_sha2_128f",
    "slh_dsa_shake_128f",
    "slh_dsa_sha2_192s",
    "slh_dsa_shake_192s",
    "slh_dsa_sha2_192f",
    "slh_dsa_shake_192f",
    "slh_dsa_sha2_256s",
    "slh_dsa_shake_256s",
    "slh_dsa_sha2_256f",
    "slh_dsa_shake_256f",
];

/// H9 section v6 metadata vocabulary (R2 new-site): the v5
/// labels plus the four Montgomery/Edwards curve labels, the six
/// HKDF size labels and the six generic-secret size labels.
pub(crate) const METADATA_LABELS_V6: [&str; 47] = [
    "rsa_1024",
    "rsa_2048",
    "rsa_3072",
    "rsa_4096",
    "rsa_other",
    "aes_128",
    "aes_192",
    "aes_256",
    "aes_other",
    "ec_p256",
    "ec_p384",
    "ec_p521",
    "unknown",
    "ml_dsa_44",
    "ml_dsa_65",
    "ml_dsa_87",
    "ml_kem_512",
    "ml_kem_768",
    "ml_kem_1024",
    "slh_dsa_sha2_128s",
    "slh_dsa_shake_128s",
    "slh_dsa_sha2_128f",
    "slh_dsa_shake_128f",
    "slh_dsa_sha2_192s",
    "slh_dsa_shake_192s",
    "slh_dsa_sha2_192f",
    "slh_dsa_shake_192f",
    "slh_dsa_sha2_256s",
    "slh_dsa_shake_256s",
    "slh_dsa_sha2_256f",
    "slh_dsa_shake_256f",
    "x25519",
    "x448",
    "ed25519",
    "ed448",
    "hkdf_96",
    "hkdf_128",
    "hkdf_192",
    "hkdf_256",
    "hkdf_384",
    "hkdf_other",
    "generic_96",
    "generic_128",
    "generic_192",
    "generic_256",
    "generic_384",
    "generic_other",
];

/// Frozen operation categories: 11 machine operations, 9 direct
/// operations, and the `operation` / `direct` / `unknown` fallbacks.
pub(crate) const CATEGORY_LABELS: [&str; 23] = [
    "digest",
    "sign",
    "verify",
    "encrypt",
    "decrypt",
    "sign_recover",
    "verify_recover",
    "message_encrypt",
    "message_decrypt",
    "message_sign",
    "message_verify",
    "generate_key",
    "generate_key_pair",
    "wrap",
    "unwrap",
    "derive",
    "encapsulate",
    "decapsulate",
    "wrap_authenticated",
    "unwrap_authenticated",
    "operation",
    "direct",
    "unknown",
];

/// Frozen key roles. `wrapped_object` is secondary (H9 §82).
pub(crate) const ROLE_LABELS: [&str; 6] = [
    "key",
    "wrapping_key",
    "wrapped_object",
    "unwrapping_key",
    "base_key",
    "other",
];
/// H9 section v2 role vocabulary: v1 plus the two KEM roles. v1
/// stays frozen; v2 sections carry these.
pub(crate) const ROLE_LABELS_V2: [&str; 8] = [
    "key",
    "wrapping_key",
    "wrapped_object",
    "unwrapping_key",
    "base_key",
    "encapsulation_key",
    "decapsulation_key",
    "other",
];

pub(crate) const UNIT_LABELS: [&str; 2] = ["operations", "message_contexts"];

pub(crate) const KEY_ROW_KEYS: [&str; 13] = [
    "instance",
    "object",
    "category",
    "role",
    "metadata_at_use",
    "unit",
    "started",
    "completed",
    "failed",
    "cancelled",
    "unknown",
    "active",
    "key_join_lost",
];
/// H9 section v7 proved-key row keys: the frozen 13 plus the
/// `inferred_family`/`inferred_size` keys. v1–v6 rows keep the
/// frozen 13; v7 sections carry all 15 on every proved row.
pub(crate) const KEY_ROW_KEYS_V7: [&str; 15] = [
    "instance",
    "object",
    "category",
    "role",
    "metadata_at_use",
    "unit",
    "started",
    "completed",
    "failed",
    "cancelled",
    "unknown",
    "active",
    "key_join_lost",
    "inferred_family",
    "inferred_size",
];
/// The closed `inferred_family` keys (§10.2): reasons ride `-v`
/// text, never this shape.
pub(crate) const INFERRED_FAMILY_KEYS: [&str; 6] = [
    "status",
    "value",
    "completions",
    "conflict_value",
    "conflict_completions",
    "further_conflicts",
];
/// The closed `inferred_size` keys (§10.2): reasons ride `-v`
/// text, never this shape (`conflict_completions` is absent by
/// design — `conflict_detail` is the second-value carrier).
pub(crate) const INFERRED_SIZE_KEYS: [&str; 5] = [
    "status",
    "detail",
    "completions",
    "conflict_detail",
    "further_conflicts",
];

/// Frozen unknown-key reasons (H9 §82 plus the R2
/// same-thread nested re-entry reason).
pub(crate) const UNKNOWN_REASONS: [&str; 7] = [
    "unbound",
    "key_join_lost",
    "metadata_unknown",
    "metadata_conflicting",
    "role_unavailable",
    "not_applicable",
    crate::semantics_key_use::SAME_THREAD_NESTED_REASON,
];

pub(crate) const UNKNOWN_ROW_KEYS: [&str; 8] = [
    "category",
    "reason",
    "unit",
    "completed",
    "failed",
    "cancelled",
    "unknown",
    "active",
];
/// H9 section v9 unknown-key row keys: the frozen 8 plus the
/// `mechanisms` by-number detail. v1–v7 rows keep the frozen 8;
/// v9 sections carry all 9 on every unknown row.
pub(crate) const UNKNOWN_ROW_KEYS_V9: [&str; 9] = [
    "category",
    "reason",
    "unit",
    "completed",
    "failed",
    "cancelled",
    "unknown",
    "active",
    "mechanisms",
];
/// The closed unknown-row mechanism entry keys (v9): the numeric
/// mechanism id plus its terminal count. No name key exists —
/// names ride `-v` text only, never this shape.
pub(crate) const UNKNOWN_MECH_ROW_KEYS: [&str; 2] = ["mechanism", "terminals"];

/// Section keys for a v3 section: v1 keys plus `unattributed`
/// beside the row buckets it counts beside.
pub(crate) const SECTION_KEYS_V3: [&str; 11] = [
    "version",
    "revision",
    "status",
    "reason",
    "sessions",
    "objects",
    "key_operations",
    "unknown_key_operations",
    "unattributed",
    "gaps",
    "budgets",
];
pub(crate) const UNATTRIBUTED_ROW_KEYS: [&str; 2] = ["reason", "count"];

pub(crate) const GAP_KEYS: [&str; 2] = ["rows", "suppressed"];
pub(crate) const GAP_ROW_KEYS: [&str; 3] = ["subject", "reason", "repeats"];
pub(crate) const GAP_SUBJECTS: [&str; 2] = ["model", "key_operation"];

/// Frozen gap reasons: the 52 model-gap snakes plus the one key-side
/// reason. The producer test enumerates every model variant into
/// this set, so the map cannot drift from the list.
pub(crate) const GAP_REASONS: [&str; 53] = [
    "bootstrap_unproven",
    "bootstrap_refused",
    "prefix_contradiction",
    "stale_prefix",
    "closed_frontier",
    "duplicate_call",
    "duplicate_completion",
    "stale_token",
    "fenced_completion",
    "malformed_fact",
    "unsupported_function",
    "domain_ended",
    "result_protocol_unavailable",
    "pending_result_unavailable",
    "output_unreadable",
    "pair_duplicate",
    "null_mechanism_cancel",
    "same_session_overlap",
    "same_thread_nested",
    "overlap_uncertain",
    "output_collision",
    "stale_origin",
    "dependency_broken",
    "unproven_input",
    "unproven_session",
    "metadata_uncertain",
    "destroy_alias",
    "close_uncertain",
    "close_all_uncertain",
    "logout_uncertain",
    "session_closed",
    "invalid_handle",
    "ambiguous_outcome",
    "session_contradiction",
    "handle_reuse",
    "finalize",
    "token_reset",
    "exec",
    "fork",
    "unload",
    "loss",
    "pending_capacity",
    "session_capacity",
    "object_capacity",
    "instance_capacity",
    "id_exhausted",
    "device_loss",
    "unseen_finalize",
    "inconsistent_mechanism",
    "outcome_lost",
    "unknown_domain",
    "domain_pruned",
    "pruned_object_referenced",
];

pub(crate) const BUDGET_KEYS: [&str; 6] = [
    "key_rows",
    "object_rows",
    "unknown_rows",
    "encoded_bytes",
    "allocation_refused",
    "refusal_reason",
];
pub(crate) const ROW_BUDGET_KEYS: [&str; 3] = ["limit", "occupied", "refused"];
pub(crate) const UNKNOWN_BUDGET_KEYS: [&str; 1] = ["occupied"];
