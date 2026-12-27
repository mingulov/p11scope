//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects.rs

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldState {
    Unknown,
    Value(FieldValue),
    /// Two claims disagreed; the earlier value is retained as history.
    Conflict(Option<FieldValue>),
    /// Current claim invalidated; the previous value is history only.
    Invalidated(Option<FieldValue>),
}

/// How one established metadata field was proven (keymeta §6/K5,
/// allowlist-v3 R2 block): a provider attribute-result read on the
/// object, or a successful creation return promoting its own finite
/// template. Requested facts never carry one; a fact never changes
/// source silently (a confirming query keeps the first establisher).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldSource {
    Query,
    CreationSuccess,
}

impl FieldSource {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::CreationSuccess => "creation_success",
        }
    }
}

/// Seven fixed metadata slots indexed by [`SafeAttributeKind`] order.
/// `sources` rides the established view only; the requested view
/// carries `None` in every slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MetadataView {
    pub(super) fields: [FieldState; METADATA_FIELDS],
    pub(super) sources: [Option<FieldSource>; METADATA_FIELDS],
}

impl MetadataView {
    pub(crate) fn field(&self, kind: SafeAttributeKind) -> FieldState {
        self.fields[field_index(kind)]
    }

    pub(crate) fn source(&self, kind: SafeAttributeKind) -> Option<FieldSource> {
        self.sources[field_index(kind)]
    }
}

pub(crate) fn field_index(kind: SafeAttributeKind) -> usize {
    match kind {
        SafeAttributeKind::Class => 0,
        SafeAttributeKind::KeyType => 1,
        SafeAttributeKind::Token => 2,
        SafeAttributeKind::ValueLen => 3,
        SafeAttributeKind::ModulusBits => 4,
        SafeAttributeKind::EcParams => 5,
        SafeAttributeKind::ParameterSet => 6,
    }
}

/// Declares [`PqcCode`] and [`PQC_SETS`] from one list, so a parameter set
/// cannot have a code without a label and a display name, or stand in
/// another order.
macro_rules! pqc_sets {
    ($($code:ident => $label:literal, $display:literal;)*) => {
        /// F16 (7.05 PQC): the closed PQC parameter-set vocabulary. The
        /// `CKP_*` numbers overlap across families, so this enum — never
        /// one raw code alone — is the label identity. Fieldless (one
        /// byte), so `KeyLabel` keeps its four-byte size and the
        /// `OpMachine == 64` layout pin holds.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum PqcCode {
            $($code),*
        }

        /// The PQC parameter sets in contract §5 table order, which is the
        /// order of [`PqcCode`]: the code, the frozen metadata-at-use label
        /// and the display name.
        pub(crate) const PQC_SETS: [(PqcCode, &str, &str); [$(PqcCode::$code),*].len()] =
            [$((PqcCode::$code, $label, $display)),*];
    };
}

pqc_sets! {
    MlDsa44 => "ml_dsa_44", "ML-DSA-44";
    MlDsa65 => "ml_dsa_65", "ML-DSA-65";
    MlDsa87 => "ml_dsa_87", "ML-DSA-87";
    MlKem512 => "ml_kem_512", "ML-KEM-512";
    MlKem768 => "ml_kem_768", "ML-KEM-768";
    MlKem1024 => "ml_kem_1024", "ML-KEM-1024";
    SlhDsaSha2128s => "slh_dsa_sha2_128s", "SLH-DSA-SHA2-128S";
    SlhDsaShake128s => "slh_dsa_shake_128s", "SLH-DSA-SHAKE-128S";
    SlhDsaSha2128f => "slh_dsa_sha2_128f", "SLH-DSA-SHA2-128F";
    SlhDsaShake128f => "slh_dsa_shake_128f", "SLH-DSA-SHAKE-128F";
    SlhDsaSha2192s => "slh_dsa_sha2_192s", "SLH-DSA-SHA2-192S";
    SlhDsaShake192s => "slh_dsa_shake_192s", "SLH-DSA-SHAKE-192S";
    SlhDsaSha2192f => "slh_dsa_sha2_192f", "SLH-DSA-SHA2-192F";
    SlhDsaShake192f => "slh_dsa_shake_192f", "SLH-DSA-SHAKE-192F";
    SlhDsaSha2256s => "slh_dsa_sha2_256s", "SLH-DSA-SHA2-256S";
    SlhDsaShake256s => "slh_dsa_shake_256s", "SLH-DSA-SHAKE-256S";
    SlhDsaSha2256f => "slh_dsa_sha2_256f", "SLH-DSA-SHA2-256F";
    SlhDsaShake256f => "slh_dsa_shake_256f", "SLH-DSA-SHAKE-256F";
}

/// A combined label from established facts of the same view only,
/// except an RSA private key's pair-inherited size (resolved by the
/// model state): the mate's established public-key size from the
/// same successful `C_GenerateKeyPair` return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyLabel {
    Aes {
        value_len: u16,
    },
    Rsa {
        modulus_bits: u16,
    },
    Ec {
        curve: SafeCurve,
    },
    Pqc(PqcCode),
    /// R2 new-site: an HKDF key with its established byte size.
    Hkdf {
        value_len: u16,
    },
    /// R2 new-site: a generic-secret key with its established byte size.
    GenericSecret {
        value_len: u16,
    },
}

impl KeyLabel {
    /// F16 (7.05 PQC): the only PQC label constructor. Accepts exactly
    /// the valid family/code pairs from PKCS #11 3.2 sections
    /// 6.67.1/6.68.1/6.69.1 (ML-DSA and ML-KEM codes 1..=3, SLH-DSA
    /// codes 1..=12); anything else is not a label.
    pub(crate) fn pqc(key_type: u16, parameter_set: u16) -> Option<Self> {
        let code = match (key_type, parameter_set) {
            (0x4a, 1) => PqcCode::MlDsa44,
            (0x4a, 2) => PqcCode::MlDsa65,
            (0x4a, 3) => PqcCode::MlDsa87,
            (0x49, 1) => PqcCode::MlKem512,
            (0x49, 2) => PqcCode::MlKem768,
            (0x49, 3) => PqcCode::MlKem1024,
            (0x4b, 1) => PqcCode::SlhDsaSha2128s,
            (0x4b, 2) => PqcCode::SlhDsaShake128s,
            (0x4b, 3) => PqcCode::SlhDsaSha2128f,
            (0x4b, 4) => PqcCode::SlhDsaShake128f,
            (0x4b, 5) => PqcCode::SlhDsaSha2192s,
            (0x4b, 6) => PqcCode::SlhDsaShake192s,
            (0x4b, 7) => PqcCode::SlhDsaSha2192f,
            (0x4b, 8) => PqcCode::SlhDsaShake192f,
            (0x4b, 9) => PqcCode::SlhDsaSha2256s,
            (0x4b, 10) => PqcCode::SlhDsaShake256s,
            (0x4b, 11) => PqcCode::SlhDsaSha2256f,
            (0x4b, 12) => PqcCode::SlhDsaShake256f,
            _ => return None,
        };
        Some(KeyLabel::Pqc(code))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObjectView {
    pub(crate) id: ObjectId,
    /// The one proven accessing session (current authority).
    pub(crate) session: SessionIncarnation,
    pub(crate) origin: ViewOrigin,
    pub(crate) creator: Option<SessionIncarnation>,
    pub(crate) birth: Birth,
    pub(crate) lifetime: Lifetime,
    pub(crate) attribution: Attribution,
    pub(crate) references: u64,
    pub(crate) key_uses: u64,
    pub(crate) requested: MetadataView,
    pub(crate) established: MetadataView,
    pub(crate) queries: [QueryStatus; METADATA_FIELDS],
    pub(crate) label: Option<KeyLabel>,
    pub(crate) accessing_sessions: usize,
    /// The creation template carried more than the eight observed
    /// cells (controller KEYMETA-T1 rulings 2026-11-16, ruling 2).
    /// Unseen fields on such a view stay unknown with the named
    /// truncation reason; never inferred from the tail.
    pub(crate) creation_truncated: bool,
    /// Per-field presence in the retained creation window: true when
    /// the kind appeared in the first eight cells, even with an
    /// unclassifiable value (fix round 3). Seen-but-valueless fields
    /// name the unsupported reason, never the truncation reason.
    pub(crate) creation_seen: [bool; METADATA_FIELDS],
    /// The view's own creation template was captured and fully read
    /// (fix round 4): a birth fact, set once at promotion, never
    /// cleared. The Edwards/Montgomery curve reason needs it —
    /// query-only keys and unread templates stay reason-free.
    pub(crate) creation_template_seen: bool,
    /// The view's own creation template carried a header or span
    /// read failure (fix round 4): a birth fact, set once at
    /// promotion, never cleared. Unseen fields on such a view name
    /// the partly-read reason.
    pub(crate) creation_partly_read: bool,
    /// The view is the slot-1 (private) half of a
    /// `C_GenerateKeyPair` return (fix round 4): a birth fact, set
    /// once at promotion, never cleared. `CKA_EC_PARAMS` lives in
    /// the public template, so the private half never carries the
    /// curve reason.
    pub(crate) keypair_private: bool,
    /// The view's creation call is one whose own template is
    /// expected to carry `CKA_EC_PARAMS` for Edwards/Montgomery
    /// keys: `C_CreateObject`, or slot 0 (public) of a
    /// `C_GenerateKeyPair` (fix round 5, controller KEYMETA-T1
    /// fix4 ruling 2026-11-16): a birth fact, set once at
    /// promotion, never cleared. Gates the unestablished-curve
    /// reason; the mismatch reason never needs it (it names
    /// observed facts).
    pub(crate) creation_expects_curve_params: bool,
}

/// Cardinalities of retained state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct StateUsage {
    pub(crate) domains: usize,
    pub(crate) instances: usize,
    pub(crate) live_sessions: usize,
    pub(crate) session_records: usize,
    pub(crate) object_records: usize,
    pub(crate) live_bindings: usize,
    pub(crate) tombstones: usize,
    pub(crate) pending_calls: usize,
    /// Live deferred async origins (6.07b): pending plus detached
    /// records awaiting their completion quantum or a death path.
    pub(crate) deferred_origins: usize,
    /// Lifetime counts (IDs minted) versus occupancy above: records are
    /// pruned and refunded only once no fence can still need them.
    pub(crate) lifetime_objects: u64,
    pub(crate) lifetime_sessions: u64,
    pub(crate) pruned_objects: u64,
    pub(crate) pruned_sessions: u64,
    pub(crate) refunded_tombstones: u64,
    pub(crate) pruned_domains: u64,
}

/// The sanitized, pointer-free projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObjectProjection {
    pub(crate) sessions: Vec<SessionView>,
    pub(crate) objects: Vec<ObjectView>,
    pub(crate) gaps: Vec<(ObjectGap, u64)>,
    pub(crate) usage: StateUsage,
}

impl ObjectProjection {
    #[cfg(test)]
    pub(crate) fn object(&self, id: ObjectId) -> Option<&ObjectView> {
        self.objects.iter().find(|view| view.id == id)
    }

    #[cfg(test)]
    pub(crate) fn session(&self, id: SessionIncarnation) -> Option<&SessionView> {
        self.sessions.iter().find(|view| view.id == id)
    }

    pub(crate) fn gap(&self, reason: ObjectGap) -> u64 {
        self.gaps
            .iter()
            .find(|(gap, _)| *gap == reason)
            .map_or(0, |(_, count)| *count)
    }
}
