//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

/// Explicit key-use evidence: association outcomes, never silent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KeyUseEvidence {
    /// Admitted receipt-less operations at terminal (S1Only starts,
    /// unassociated starts, async starts): definite S1, unknown key.
    pub unknown_key_rows: u64,
    /// Ends observed without their start (stream splice; unreachable
    /// from one reducer pass): fixed-counter outcomes, no fabricated
    /// starts.
    pub orphan_ends: u64,
    /// Receipts outside the classified role vocabulary.
    pub unclassified_roles: u64,
    /// True once any association was refused at full budget: the
    /// projection's semantic coverage is PARTIAL from then on.
    pub partial: bool,
    /// Associations refused at N+1 (started or direct-completed
    /// without a reserved aggregate slot): S1 preserved, key row
    /// omitted.
    pub rows_refused: u64,
    /// Terminals that landed without a reserved bucket (refused
    /// starts and refused directs): counted, allocation-free, never
    /// rows.
    pub refused_terminals: u64,
    /// Receipts dropped because their category never binds keys
    /// (generation, ordinary digest, reference-only directs, KEM).
    pub dropped_receipts: u64,
    /// Active associations ended by retirement before their S1
    /// terminal (`key_join_lost` applications).
    pub join_lost: u64,
    /// Exact duplicate starts refused without touching the retained
    /// custody (same instance and operation identity delivered
    /// twice): counted, never an overwrite.
    pub duplicate_starts: u64,
    /// Terminal lengths disagreeing with the operation's retained
    /// corroboration (keymeta §5.4): counted as the named
    /// `corroboration_mismatch` residual, never a conflict.
    pub corroboration_mismatches: u64,
    /// Wrapped-material parks refused past the park budget (the
    /// aggregate capacity): counted as the named
    /// `wrapped_park_refused` gap, never silent, never a row, never
    /// coverage loss.
    pub parked_refused: u64,
    /// Unknown-summary terminals whose mechanism detail was refused
    /// past [`MAX_UNKNOWN_MECHANISMS_PER_BUCKET`]: counted as the
    /// named `unknown_mechanism_rows_refused` gap, never silent,
    /// never a row, never coverage loss (row counters stay exact).
    pub unknown_mechanism_refused: u64,
}

/// One inferred key's lifecycle status (keymeta §10.2): unknown
/// (no evidence, or evidence outside every map), inferred, conflicting
/// (two distinct values, or an incompatible established fact), or
/// unsupported (evidence exists but the subset has no map). Families
/// never report unsupported: unlisted mechanisms are unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum InferredStatus {
    #[default]
    Unknown,
    Inferred,
    Conflicting,
    Unsupported,
}

/// One row's inferred family accumulation (keymeta §4.4): the first
/// value stays pinned with its supporting completions, a second
/// distinct specific family rides the conflict pair, and further
/// distinct values count without listing. The `secret` superclass
/// accumulates beside any family and never flips. `completions`
/// counts every completion carrying family evidence (specific,
/// secret-beside and further values alike); `value_completions`
/// counts the first value's own support for the `-v` pair display.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct FamilyState {
    pub status: InferredStatus,
    pub value: Option<crate::keymeta::KeyFamily>,
    pub completions: u64,
    pub value_completions: u64,
    pub conflict_value: Option<crate::keymeta::KeyFamily>,
    pub conflict_completions: u64,
    pub further: u64,
    pub reason: Option<&'static str>,
    /// Seen further-value bitmask (discriminant bits): repeats never
    /// double-count `further`.
    pub further_seen: u32,
}

/// One row's inferred size accumulation (keymeta §5.4): same
/// keep-first-two-count-extras rule as families. "Same size" means
/// same detail kind plus size params — the evidence tag does not
/// count, and the detail keeps the first tag. `unsupported` never
/// overwrites `inferred` and never flips.
/// RSA further values track exactly in a 1985-bit bitmap (64..=2048
/// modulus octets); wrapped-material further values track exactly in
/// an 8192-bit bitmap (0..=8191 material octets, the
/// [`crate::keymeta::WRAPPED_MATERIAL_MAX`] admission bound); the
/// remaining non-RSA kinds deduplicate in a capped set (their finite
/// total is 20 — 3 EC, 2 EdDSA, 3 DSA, 12 PQC — so the cap never
/// binds them).
pub(crate) const FURTHER_SEEN_CAP: usize = 64;

/// RSA admitted octet bounds (§5.2): 64..=2048 inclusive.
pub(crate) const RSA_FURTHER_MIN: u64 = 64;

pub(crate) const RSA_FURTHER_MAX: u64 = 2048;

/// Bitmap words covering the 1985 RSA octets (32×64).
pub(crate) const RSA_FURTHER_WORDS: usize = 32;

/// Bitmap words covering the 8192 wrapped-material octets (128×64).
pub(crate) const WRAPPED_FURTHER_WORDS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct SizeState {
    pub status: InferredStatus,
    pub detail: Option<(crate::keymeta::SizeDetail, crate::keymeta::EvidenceTag)>,
    pub completions: u64,
    pub conflict_detail: Option<(crate::keymeta::SizeDetail, crate::keymeta::EvidenceTag)>,
    pub further: u64,
    pub reason: Option<&'static str>,
    /// Remembered non-RSA, non-wrapped further size details for
    /// repeat suppression (capped at [`FURTHER_SEEN_CAP`]; tags never
    /// compared; the finite kinds total 20, so the cap never binds).
    pub further_seen: Vec<crate::keymeta::SizeDetail>,
    /// Exact RSA further-octet bitmap, bit `octets - 64`.
    pub rsa_further_seen: [u64; RSA_FURTHER_WORDS],
    /// Exact wrapped-material further-octet bitmap, bit
    /// `material_octets`, allocated on the first wrapped further
    /// value: rows without wrapped conflicts carry no bitmap.
    pub wrapped_further_seen: Option<Box<[u64; WRAPPED_FURTHER_WORDS]>>,
}

/// One completion's size input after flag/trailer resolution: the
/// flag is off, the flag was on but the sizes lane failed to start
/// (key rows continue without lengths), the completion carried no
/// trailer, the trailer was BPF-unavailable, or a length value
/// arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SizeInput {
    Off,
    SizesUnavailable,
    NoEvidence,
    Unavailable,
    Value(u64),
}

/// One proved row's inferred keys (keymeta §10.2): family (both
/// modes) and size (flag-on lengths only).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct RowInference {
    pub family: FamilyState,
    pub size: SizeState,
}

impl RowInference {
    /// Whether either key is non-blank (§10.1 v7 trigger): a valued,
    /// conflicting or unsupported state, or an unknown carrying
    /// completions. Zero-completion reasons (the off-mode hint,
    /// absent evidence) render JSON-identical to blank and never
    /// trigger on their own; `-v` still shows every named reason.
    pub(crate) fn is_v7_content(&self) -> bool {
        let family = self.family.status != InferredStatus::Unknown || self.family.completions > 0;
        let size = self.size.status != InferredStatus::Unknown || self.size.completions > 0;
        family || size
    }
}

/// One parked wrapped-material fact (keymeta §5.4 U1): evidence
/// about a key with no sealed row yet, keyed by its view. The
/// view's first sealed row carries it (forward-fill, never a
/// `metadata_at_use` rewrite); invalidation drops it with the view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParkedSize {
    pub detail: crate::keymeta::SizeDetail,
    pub tag: crate::keymeta::EvidenceTag,
}

impl FamilyState {
    /// Accumulate one mechanism-less completion: no family evidence,
    /// so the row names its unknown with `no_mechanism` and counts
    /// no family completion (mirroring the size side's
    /// absent-evidence reasons). The absent reason is weak: it only
    /// fills a blank unknown, never overwrites counted evidence, and
    /// later counted mechanism evidence replaces it.
    pub(crate) fn accumulate_no_mechanism(&mut self) {
        use crate::keymeta::REASON_NO_MECHANISM;
        if self.status == InferredStatus::Unknown && self.reason.is_none() {
            self.reason = Some(REASON_NO_MECHANISM);
        }
    }

    /// Whether counted mechanism evidence may still name this
    /// unknown: blank, or carrying only the weak zero-evidence
    /// absent reason (the size side's weakest-unknown rule).
    pub(super) fn accepts_evidence_reason(&self) -> bool {
        self.status == InferredStatus::Unknown
            && matches!(
                self.reason,
                None | Some(crate::keymeta::REASON_NO_MECHANISM)
            )
    }

    /// Accumulate one mechanism-present completion (§4.4): first
    /// value pins with support, a second distinct specific family
    /// rides the conflict pair, further distinct values count once
    /// each, and the `secret` superclass accumulates beside any
    /// family without ever flipping.
    pub(crate) fn accumulate_family(
        &mut self,
        established: Option<crate::keymeta::EstablishedKind>,
        mechanism: u64,
    ) {
        use crate::keymeta::KeyFamily;
        use crate::keymeta::{REASON_UNLISTED_MECHANISM, families_compatible, infer_family};
        // Every mechanism-present terminal is family evidence.
        self.completions = self.completions.saturating_add(1);
        let Some(family) = infer_family(mechanism) else {
            // Counted evidence replaces the weak absent reason, so both
            // arrival orders agree; the first counted reason still wins.
            if self.accepts_evidence_reason() {
                self.reason = Some(REASON_UNLISTED_MECHANISM);
            }
            return;
        };
        if family == KeyFamily::Secret {
            // Alone, secret is the value; beside a specific family
            // its count joins the block total without ever flipping.
            if self.value.is_none() && self.status == InferredStatus::Unknown {
                self.value = Some(KeyFamily::Secret);
                self.status = InferredStatus::Inferred;
                self.value_completions = 1;
                self.reason = None;
            }
            return;
        }
        // A specific family upgrades a secret-only value (secret
        // never conflicts, in either direction).
        if self.value == Some(KeyFamily::Secret) {
            self.value = Some(family);
            self.value_completions = 1;
            self.status = InferredStatus::Inferred;
            self.reason = None;
            if let Some(kind) = established
                && !families_compatible(family, mechanism, kind)
            {
                self.status = InferredStatus::Conflicting;
            }
            return;
        }
        match self.value {
            None => {
                // First specific value (blank or reasoned unknown):
                // pin with support, clear any prior unknown reason,
                // then check the frozen established fact (an
                // incompatible pair conflicts with the established
                // side omitted — the label stands on the row).
                self.value = Some(family);
                self.value_completions = 1;
                self.status = InferredStatus::Inferred;
                self.reason = None;
                if let Some(kind) = established
                    && !families_compatible(family, mechanism, kind)
                {
                    self.status = InferredStatus::Conflicting;
                }
            }
            Some(current) if current == family => {
                self.value_completions = self.value_completions.saturating_add(1);
                // Every specific-family completion rechecks its own
                // mechanism qualifier (§4.5): a later ECMQV on a
                // Montgomery key conflicts even though the family name
                // repeats. Only flips to conflicting, never back.
                if let Some(kind) = established
                    && !families_compatible(family, mechanism, kind)
                {
                    self.status = InferredStatus::Conflicting;
                }
            }
            Some(_) => match self.conflict_value {
                None => {
                    self.conflict_value = Some(family);
                    self.conflict_completions = 1;
                    self.status = InferredStatus::Conflicting;
                }
                Some(second) if second == family => {
                    self.conflict_completions = self.conflict_completions.saturating_add(1);
                }
                Some(_) => {
                    let bit = 1u32 << (family as u32);
                    if self.further_seen & bit == 0 {
                        self.further_seen |= bit;
                        self.further = self.further.saturating_add(1);
                    }
                }
            },
        }
    }
}

impl SizeState {
    /// Accumulate one completion's size input (§5.4): valued evidence
    /// upgrades unknowns, same sizes keep the first tag, distinct
    /// sizes conflict with extras counted once each, `unsupported`
    /// never overwrites `inferred`, and a later classified size
    /// replaces a detail-less `unsupported`.
    /// `established` is the combined size/curve label (exact params);
    /// `established_type` is the key type alone (§4.5 family gate when
    /// no combined label exists).
    pub(crate) fn accumulate_size(
        &mut self,
        established: Option<crate::keymeta::EstablishedKind>,
        established_type: Option<crate::keymeta::EstablishedKind>,
        mechanism: Option<u64>,
        tag: Option<crate::keymeta::EvidenceTag>,
        input: SizeInput,
    ) {
        use crate::keymeta::{
            REASON_KEY_SIZES_UNAVAILABLE, REASON_LENGTH_UNAVAILABLE, REASON_NO_LENGTH_EVIDENCE,
            REASON_SIZE_INFERENCE_OFF, SizeOutcome, classify_size,
        };
        // The weakest unknowns (no reason yet, or a mode/absence
        // reason) lose to everything; only they accept a new reason.
        let weakest = self.status == InferredStatus::Unknown
            && matches!(
                self.reason,
                None | Some(REASON_SIZE_INFERENCE_OFF)
                    | Some(REASON_KEY_SIZES_UNAVAILABLE)
                    | Some(REASON_NO_LENGTH_EVIDENCE)
            );
        match input {
            SizeInput::Off => {
                if weakest {
                    self.reason = Some(REASON_SIZE_INFERENCE_OFF);
                }
            }
            SizeInput::SizesUnavailable => {
                if weakest {
                    self.reason = Some(REASON_KEY_SIZES_UNAVAILABLE);
                }
            }
            SizeInput::NoEvidence => {
                if weakest {
                    self.reason = Some(REASON_NO_LENGTH_EVIDENCE);
                }
            }
            SizeInput::Unavailable => {
                self.completions = self.completions.saturating_add(1);
                if weakest {
                    self.reason = Some(REASON_LENGTH_UNAVAILABLE);
                }
            }
            SizeInput::Value(length) => {
                self.completions = self.completions.saturating_add(1);
                let Some(tag) = tag else {
                    // Unreachable: seals trailer only evidence
                    // endpoints, whose categories always map. Treat a
                    // tagless length as absent evidence, never guess.
                    debug_assert!(false, "a classified length always carries its evidence tag");
                    if weakest {
                        self.reason = Some(REASON_NO_LENGTH_EVIDENCE);
                    }
                    return;
                };
                match classify_size(mechanism, tag, length) {
                    SizeOutcome::Unknown { reason } => {
                        if weakest {
                            self.reason = Some(reason);
                        }
                    }
                    SizeOutcome::Unsupported { reason } => {
                        if weakest {
                            self.status = InferredStatus::Unsupported;
                            self.reason = Some(reason);
                        }
                    }
                    SizeOutcome::Inferred(detail) => {
                        self.accumulate_detail(
                            established,
                            established_type,
                            mechanism,
                            tag,
                            detail,
                        );
                    }
                }
            }
        }
    }

    /// Accumulate one classified size detail: first value pins (with
    /// the established-size check), same sizes keep the first tag, a
    /// second distinct size rides the conflict pair, and further
    /// distinct sizes count once each (exact: RSA and wrapped
    /// bitmaps, finite kinds in the capped set). Wrapped material is
    /// compatible with any typed detail in either order (it measures
    /// the encoded key, never the modulus or field): the typed
    /// detail stands. A terminal classified size replaces an
    /// `unsupported` that carries no detail; forward-filled parks
    /// still pin (gated at the fill site).
    pub(super) fn accumulate_detail(
        &mut self,
        established: Option<crate::keymeta::EstablishedKind>,
        established_type: Option<crate::keymeta::EstablishedKind>,
        mechanism: Option<u64>,
        tag: crate::keymeta::EvidenceTag,
        detail: crate::keymeta::SizeDetail,
    ) {
        use crate::keymeta::SizeDetail;
        use crate::keymeta::{families_compatible, same_size, size_compatible, size_family};
        // `unsupported` with a detail pins; a detail-less
        // unsupported yields to terminal classified evidence.
        if self.status == InferredStatus::Unsupported && self.detail.is_some() {
            return;
        }
        let incoming_wrapped = matches!(detail, SizeDetail::WrappedMaterial { .. });
        match self.detail.as_ref() {
            None => {
                // A length-only EC class publishes its established
                // curve beside the standing label when the length
                // agrees with it; the curve is established, never
                // inferred from the length alone.
                let detail = crate::keymeta::with_established_curve(detail, established, mechanism);
                self.detail = Some((detail.clone(), tag));
                self.status = InferredStatus::Inferred;
                self.reason = None;
                if let (Some(kind), Some(mechanism)) = (established, mechanism)
                    && !size_compatible(&detail, mechanism, kind)
                {
                    self.status = InferredStatus::Conflicting;
                } else if established.is_none()
                    && let (Some(type_kind), Some(mechanism)) = (established_type, mechanism)
                    && let Some(family) = size_family(&detail)
                    && !families_compatible(family, mechanism, type_kind)
                {
                    // Type-only: no size params to contradict, but the
                    // implied family still gates (§4.5).
                    self.status = InferredStatus::Conflicting;
                }
            }
            Some((current, _)) if same_size(current, &detail) => {
                // Same size: the first tag stands.
            }
            Some((SizeDetail::WrappedMaterial { .. }, _)) if !incoming_wrapped => {
                // Wrapped current, typed incoming: compatible (the
                // size_compatible rule); the typed detail becomes the
                // value with the first-value established checks. Only
                // flips to conflicting, never back.
                let conflicting = if let (Some(kind), Some(mechanism)) = (established, mechanism) {
                    !size_compatible(&detail, mechanism, kind)
                } else if established.is_none()
                    && let (Some(type_kind), Some(mechanism)) = (established_type, mechanism)
                    && let Some(family) = size_family(&detail)
                {
                    !families_compatible(family, mechanism, type_kind)
                } else {
                    false
                };
                self.detail = Some((detail, tag));
                self.reason = None;
                if conflicting {
                    self.status = InferredStatus::Conflicting;
                }
            }
            Some((current, _))
                if incoming_wrapped && !matches!(current, SizeDetail::WrappedMaterial { .. }) =>
            {
                // Typed current, wrapped incoming: compatible (the
                // same rule); the typed value stands, status untouched.
            }
            Some(_) => match self.conflict_detail.as_ref() {
                None => {
                    self.conflict_detail = Some((detail, tag));
                    self.status = InferredStatus::Conflicting;
                }
                Some((second, _)) if same_size(second, &detail) => {}
                Some(_) => {
                    // RSA further octets track exactly in the bitmap;
                    // wrapped-material further octets track exactly in
                    // their bitmap; the remaining non-RSA kinds are
                    // finite (20), so the capped set is exact for them.
                    if let crate::keymeta::SizeDetail::Rsa { modulus_bytes, .. } = &detail
                        && (RSA_FURTHER_MIN..=RSA_FURTHER_MAX).contains(modulus_bytes)
                    {
                        let bit = (modulus_bytes - RSA_FURTHER_MIN) as usize;
                        let (word, offset) = (bit / 64, bit % 64);
                        if self.rsa_further_seen[word] & (1u64 << offset) == 0 {
                            self.rsa_further_seen[word] |= 1u64 << offset;
                            self.further = self.further.saturating_add(1);
                        }
                    } else if let crate::keymeta::SizeDetail::WrappedMaterial {
                        material_octets,
                        ..
                    } = &detail
                        && *material_octets <= crate::keymeta::WRAPPED_MATERIAL_MAX
                    {
                        let bit = *material_octets as usize;
                        let (word, offset) = (bit / 64, bit % 64);
                        let seen = self
                            .wrapped_further_seen
                            .get_or_insert_with(|| Box::new([0; WRAPPED_FURTHER_WORDS]));
                        if seen[word] & (1u64 << offset) == 0 {
                            seen[word] |= 1u64 << offset;
                            self.further = self.further.saturating_add(1);
                        }
                    } else if !self
                        .further_seen
                        .iter()
                        .any(|seen| same_size(seen, &detail))
                    {
                        if self.further_seen.len() < FURTHER_SEEN_CAP {
                            self.further_seen.push(detail);
                        }
                        self.further = self.further.saturating_add(1);
                    }
                }
            },
        }
    }
}
