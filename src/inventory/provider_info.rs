//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Userspace half of v0.8.0 keymeta Task 7 (spec §17): 176-byte INFO
//! record decode, padded-string parsing, the (module, caller,
//! slot[, mechanism]) join and the section-version-8 projection
//! (`modules[].provider_info` plus the top-level
//! `provider_observations` section).
//!
//! The INFO drain in the inventory session feeds
//! [`decode_info_record`] + [`InfoJoin::ingest`] (resolving endpoint
//! → module and the header identity → caller incarnation itself)
//! and calls [`InfoJoin::note_aliased_endpoint`] /
//! [`InfoJoin::note_return_deferred`] for the attach-side gaps. The
//! shared adapters, read lists and wire codes live in
//! `p11scope_ebpf_common::inventory_info` / `object_flow`; the
//! root-crate LP64 cross-check pins them against cryptoki-sys.

use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
use crate::discovery::caller_registry::{CallerId, ModuleId};
use p11scope_ebpf_common::inventory_info::{
    INFO_HEADER_LEN, INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN, INFO_LAYOUT_ILP32,
    INFO_LAYOUT_LP64, INFO_PAYLOAD_MAX, INFO_RECORD_LEN, INFO_STATUS_OK, INFO_STATUS_UNAVAILABLE,
    INFO_VERSION, InfoTrailer,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
/// Named reason on a padded string refused for non-UTF8 bytes.
pub(crate) const INFO_STRING_NON_UTF8: &str = "non_utf8_bytes";
/// Departed-INFO rows retired per fold call (spec §17.5, INV-2):
/// one bounded slice per call, resumable across calls, so a single
/// caller can never stall a pass no matter how many rows it owns.
pub(crate) const INFO_FOLD_ROWS_PER_CALL: usize = 64;
/// Mechanism rows kept per (module, caller, slot); extras refuse.
pub(crate) const INFO_MAX_MECHANISMS_PER_SLOT: usize = 128;
/// Token rows kept run-wide; new rows past this refuse with the
/// named `info_token_rows_refused` gap. Mirrors the retained-table
/// caller/module bound (`DEFAULT_MAX_CALLERS`).
pub(crate) const INFO_MAX_TOKEN_ROWS: usize = 4096;
/// Mechanism rows kept run-wide beside the per-slot cap; new rows
/// past this refuse with the named `info_mechanism_rows_refused`
/// gap. Mirrors the retained-table edge bound (`DEFAULT_MAX_EDGES`).
pub(crate) const INFO_MAX_MECHANISM_ROWS: usize = 32768;
/// Section version of the Task 7 projection (spec §10.1 allocator).
pub(crate) const PROVIDER_OBSERVATIONS_VERSION: u8 = 8;

/// Exact payload bytes per (kind, layout) (spec §17.1).
fn info_payload_len(kind: u8, layout: u8) -> Option<u8> {
    match (kind, layout) {
        (INFO_KIND_PROVIDER, INFO_LAYOUT_LP64) => Some(76),
        (INFO_KIND_PROVIDER, INFO_LAYOUT_ILP32) => Some(72),
        (INFO_KIND_TOKEN, INFO_LAYOUT_LP64) => Some(76),
        (INFO_KIND_TOKEN, INFO_LAYOUT_ILP32) => Some(64),
        (INFO_KIND_MECHANISM, INFO_LAYOUT_LP64) => Some(24),
        (INFO_KIND_MECHANISM, INFO_LAYOUT_ILP32) => Some(12),
        _ => None,
    }
}

/// One decoded 176-byte info record (spec §17.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InfoRecord {
    pub endpoint: u32,
    pub kind: u8,
    pub layout: u8,
    pub host_tgid: u32,
    pub task_cookie: u64,
    pub exec_id: u64,
    pub slot: u64,
    pub mechanism: u64,
    pub status: u8,
    pub payload_len: u8,
    pub payload: [u8; INFO_PAYLOAD_MAX],
}

fn le_u16(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

fn le_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn le_u64(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

/// Decode + validate one 176-byte record: exact length, known
/// header kind/layout with zero reserved, the slot/mechanism
/// placement rules, then trailer version, kind/layout agreement,
/// known status, exact payload length, zero reserved and zero
/// trailer slack past `payload_len` (spec §17.4). Refusals carry
/// named reasons. Endpoint resolution (known endpoint → module) is
/// the drain's job.
pub(crate) fn decode_info_record(bytes: &[u8]) -> Result<InfoRecord, &'static str> {
    if bytes.len() != INFO_RECORD_LEN {
        return Err("bad_length");
    }
    let kind = bytes[4];
    if !matches!(
        kind,
        INFO_KIND_PROVIDER | INFO_KIND_TOKEN | INFO_KIND_MECHANISM
    ) {
        return Err("unknown_kind");
    }
    let layout = bytes[5];
    if layout != INFO_LAYOUT_LP64 && layout != INFO_LAYOUT_ILP32 {
        return Err("unknown_layout");
    }
    if bytes[6..8] != [0, 0] || bytes[12..16] != [0, 0, 0, 0] {
        return Err("nonzero_reserved");
    }
    // Slot/mechanism placement (spec §17.4): slot is 0 for
    // C_GetInfo, mechanism is 0 for C_GetInfo/C_GetTokenInfo.
    let slot = le_u64(bytes, 32);
    let mechanism = le_u64(bytes, 40);
    if kind == INFO_KIND_PROVIDER && slot != 0 {
        return Err("nonzero_slot");
    }
    if kind != INFO_KIND_MECHANISM && mechanism != 0 {
        return Err("nonzero_mechanism");
    }
    // Trailer field positions come from the shared InfoTrailer
    // layout, never from copied numbers.
    let trailer = INFO_HEADER_LEN;
    let version_at = trailer + core::mem::offset_of!(InfoTrailer, version);
    let kind_at = trailer + core::mem::offset_of!(InfoTrailer, kind);
    let status_at = trailer + core::mem::offset_of!(InfoTrailer, status);
    let layout_at = trailer + core::mem::offset_of!(InfoTrailer, layout);
    let payload_len_at = trailer + core::mem::offset_of!(InfoTrailer, payload_len);
    let reserved_at = trailer + core::mem::offset_of!(InfoTrailer, reserved);
    let payload_at = trailer + core::mem::offset_of!(InfoTrailer, payload);
    debug_assert_eq!(payload_at + INFO_PAYLOAD_MAX, INFO_RECORD_LEN);
    if le_u16(bytes, version_at) != INFO_VERSION {
        return Err("unknown_version");
    }
    if bytes[kind_at] != kind {
        return Err("kind_mismatch");
    }
    if bytes[layout_at] != layout {
        return Err("layout_mismatch");
    }
    let status = bytes[status_at];
    if status != INFO_STATUS_OK && status != INFO_STATUS_UNAVAILABLE {
        return Err("unknown_status");
    }
    if bytes[reserved_at..reserved_at + 2] != [0, 0] {
        return Err("nonzero_reserved");
    }
    let payload_len = bytes[payload_len_at];
    if Some(payload_len) != info_payload_len(kind, layout) {
        return Err("bad_payload_len");
    }
    // Trailer slack past payload_len is zero-filled by the writer;
    // nonzero bytes are a writer bug and refuse (spec §17.4).
    let payload_end = payload_at + INFO_PAYLOAD_MAX;
    if bytes[payload_at + usize::from(payload_len)..payload_end]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err("nonzero_trailer_slack");
    }
    // Status 1 (unavailable) carries a zero payload over the whole
    // window: the return adapter zeroes it before emitting, so any
    // nonzero byte inside the declared prefix refuses (spec §17.1).
    if status == INFO_STATUS_UNAVAILABLE
        && bytes[payload_at..payload_at + usize::from(payload_len)]
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err("nonzero_unavailable_payload");
    }
    let mut payload = [0u8; INFO_PAYLOAD_MAX];
    payload.copy_from_slice(&bytes[payload_at..payload_end]);
    Ok(InfoRecord {
        endpoint: le_u32(bytes, 0),
        kind,
        layout,
        host_tgid: le_u32(bytes, 8),
        task_cookie: le_u64(bytes, 16),
        exec_id: le_u64(bytes, 24),
        slot,
        mechanism,
        status,
        payload_len,
        payload,
    })
}

/// Trim one space-padded fixed-width string: truncate at the first
/// embedded NUL, trim trailing spaces; all-spaces publishes as the
/// empty string. Non-UTF8 refuses the field (spec §17.1).
pub(crate) fn trim_padded(bytes: &[u8]) -> Result<String, &'static str> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let mut text = &bytes[..end];
    while text.last() == Some(&b' ') {
        text = &text[..text.len() - 1];
    }
    std::str::from_utf8(text)
        .map(str::to_string)
        .map_err(|_| INFO_STRING_NON_UTF8)
}

/// Parsed `CK_INFO` payload: versions, padded strings, flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CkInfoValues {
    pub cryptoki_major: u8,
    pub cryptoki_minor: u8,
    pub manufacturer: Result<String, &'static str>,
    pub flags: u64,
    pub description: Result<String, &'static str>,
    pub library_major: u8,
    pub library_minor: u8,
}

/// Parsed `CK_TOKEN_INFO` ranges: manufacturer, model, flags (whole
/// word, incl. PIN-state bits), PIN lengths, versions. No other
/// token byte exists in this struct (spec §17.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenValues {
    pub manufacturer: Result<String, &'static str>,
    pub model: Result<String, &'static str>,
    pub flags: u64,
    pub pin_min_len: u64,
    pub pin_max_len: u64,
    pub hardware_major: u8,
    pub hardware_minor: u8,
    pub firmware_major: u8,
    pub firmware_minor: u8,
}

/// Parsed `CK_MECHANISM_INFO`: raw mechanism-dependent numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MechanismValues {
    pub min_key_size: u64,
    pub max_key_size: u64,
    pub flags: u64,
}

/// Parsed payload by record kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InfoValues {
    Provider(CkInfoValues),
    Token(TokenValues),
    Mechanism(MechanismValues),
}

fn parse_ck_info(payload: &[u8], layout: u8) -> CkInfoValues {
    let word = layout == INFO_LAYOUT_LP64;
    let flags = if word {
        le_u64(payload, 34)
    } else {
        u64::from(le_u32(payload, 34))
    };
    let (description, library) = if word {
        (&payload[42..74], &payload[74..76])
    } else {
        (&payload[38..70], &payload[70..72])
    };
    CkInfoValues {
        cryptoki_major: payload[0],
        cryptoki_minor: payload[1],
        manufacturer: trim_padded(&payload[2..34]),
        flags,
        description: trim_padded(description),
        library_major: library[0],
        library_minor: library[1],
    }
}

fn parse_token(payload: &[u8], layout: u8) -> TokenValues {
    // The PIN window packs ulMaxPinLen before ulMinPinLen (struct
    // address order, spec §17.1): LP64 payload+56 is struct
    // ulMaxPinLen@136 and payload+64 is ulMinPinLen@144; ia32
    // payload+52 is struct ulMaxPinLen@116 and payload+56 is
    // ulMinPinLen@120.
    let word = layout == INFO_LAYOUT_LP64;
    let (flags, pin_max_len, pin_min_len, versions) = if word {
        (
            le_u64(payload, 48),
            le_u64(payload, 56),
            le_u64(payload, 64),
            &payload[72..76],
        )
    } else {
        (
            u64::from(le_u32(payload, 48)),
            u64::from(le_u32(payload, 52)),
            u64::from(le_u32(payload, 56)),
            &payload[60..64],
        )
    };
    TokenValues {
        manufacturer: trim_padded(&payload[0..32]),
        model: trim_padded(&payload[32..48]),
        flags,
        pin_min_len,
        pin_max_len,
        hardware_major: versions[0],
        hardware_minor: versions[1],
        firmware_major: versions[2],
        firmware_minor: versions[3],
    }
}

fn parse_mechanism(payload: &[u8], layout: u8) -> MechanismValues {
    if layout == INFO_LAYOUT_LP64 {
        MechanismValues {
            min_key_size: le_u64(payload, 0),
            max_key_size: le_u64(payload, 8),
            flags: le_u64(payload, 16),
        }
    } else {
        MechanismValues {
            min_key_size: u64::from(le_u32(payload, 0)),
            max_key_size: u64::from(le_u32(payload, 4)),
            flags: u64::from(le_u32(payload, 8)),
        }
    }
}

/// Parse a decoded record's payload (§17.1 ranges). Lengths are
/// exact by construction; strings refuse per field, never the row.
pub(crate) fn parse_info_payload(record: &InfoRecord) -> InfoValues {
    let payload = &record.payload[..usize::from(record.payload_len)];
    match record.kind {
        INFO_KIND_PROVIDER => InfoValues::Provider(parse_ck_info(payload, record.layout)),
        INFO_KIND_TOKEN => InfoValues::Token(parse_token(payload, record.layout)),
        _ => InfoValues::Mechanism(parse_mechanism(payload, record.layout)),
    }
}

/// Per-module provider facts (rides `modules[].provider_info`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProviderInfo {
    pub cryptoki_major: u8,
    pub cryptoki_minor: u8,
    pub manufacturer: Option<String>,
    pub manufacturer_reason: Option<&'static str>,
    pub description: Option<String>,
    pub description_reason: Option<&'static str>,
    pub flags: u64,
    pub library_major: u8,
    pub library_minor: u8,
}

/// One (module, caller, slot) token row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenRow {
    pub module: ModuleId,
    pub caller: CallerId,
    pub slot: u64,
    pub manufacturer: Option<String>,
    pub manufacturer_reason: Option<&'static str>,
    pub model: Option<String>,
    pub model_reason: Option<&'static str>,
    pub hardware_major: u8,
    pub hardware_minor: u8,
    pub firmware_major: u8,
    pub firmware_minor: u8,
    pub flags: u64,
    pub pin_min_len: u64,
    pub pin_max_len: u64,
    pub completions: u64,
    pub changes: u64,
    pub instance: Option<RegistryInstanceId>,
}

/// One (module, caller, slot, mechanism) mechanism row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MechanismRow {
    pub module: ModuleId,
    pub caller: CallerId,
    pub slot: u64,
    pub mechanism: u64,
    pub min_key_size: u64,
    pub max_key_size: u64,
    pub flags: u64,
    pub completions: u64,
    pub changes: u64,
    pub instance: Option<RegistryInstanceId>,
}

/// Named section gaps, all counted (spec §17.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProviderGaps {
    pub aliased: u64,
    pub return_deferred: u64,
    pub return_refused_hazard: u64,
    pub caller_unavailable: u64,
    pub mechanism_refused: u64,
    pub tokens_refused: u64,
    pub mechanisms_refused: u64,
    pub tokens_departed: u64,
    pub mechanisms_departed: u64,
    pub fact_unavailable: u64,
}

impl ProviderGaps {
    /// Fixed provider-gap reason order (spec §17.5): the single
    /// source of the reason names and their order, shared by the
    /// JSON `gaps[]` and the verbose `provider info gaps` line.
    /// Every reason here must appear in the schema prose list
    /// (`docs/schema/inventory-v1.md` `gaps[]` bullet) and in the
    /// frozen v8 schema enum — pinned by
    /// `info_gap_reasons_all_appear_in_schema_prose` and
    /// `info_gap_reasons_match_schema_enum`.
    pub(crate) const REASONS: [&str; 10] = [
        "info_aliased_endpoint",
        "info_return_deferred",
        "info_return_refused_hazard",
        "info_caller_unavailable",
        "mechanism_info_refused",
        "info_token_rows_refused",
        "info_mechanism_rows_refused",
        "info_token_departed_folded",
        "info_mechanism_departed_folded",
        "info_fact_unavailable",
    ];

    /// `(reason, count)` pairs in [`Self::REASONS`] order. The
    /// exhaustive destructure fails to compile when a field is
    /// added, so a new reason cannot silently bypass the
    /// renderers: it must take a pair here.
    pub(crate) fn ordered(&self) -> [(&'static str, u64); 10] {
        let Self {
            aliased,
            return_deferred,
            return_refused_hazard,
            caller_unavailable,
            mechanism_refused,
            tokens_refused,
            mechanisms_refused,
            tokens_departed,
            mechanisms_departed,
            fact_unavailable,
        } = self;
        [
            (Self::REASONS[0], *aliased),
            (Self::REASONS[1], *return_deferred),
            (Self::REASONS[2], *return_refused_hazard),
            (Self::REASONS[3], *caller_unavailable),
            (Self::REASONS[4], *mechanism_refused),
            (Self::REASONS[5], *tokens_refused),
            (Self::REASONS[6], *mechanisms_refused),
            (Self::REASONS[7], *tokens_departed),
            (Self::REASONS[8], *mechanisms_departed),
            (Self::REASONS[9], *fact_unavailable),
        ]
    }

    /// Every named gap counted once: the concise coverage segment's
    /// total, equal to the JSON `gaps[].count` sum.
    pub(crate) fn total(&self) -> u64 {
        self.aliased
            .saturating_add(self.return_deferred)
            .saturating_add(self.return_refused_hazard)
            .saturating_add(self.caller_unavailable)
            .saturating_add(self.mechanism_refused)
            .saturating_add(self.tokens_refused)
            .saturating_add(self.mechanisms_refused)
            .saturating_add(self.tokens_departed)
            .saturating_add(self.mechanisms_departed)
            .saturating_add(self.fact_unavailable)
    }
}

/// The joined Task 7 projection (top-level section content).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProviderObservations {
    pub tokens: Vec<TokenRow>,
    pub mechanisms: Vec<MechanismRow>,
    pub gaps: ProviderGaps,
}

impl ProviderObservations {
    pub(crate) fn is_empty(&self) -> bool {
        self.tokens.is_empty() && self.mechanisms.is_empty() && self.gaps == ProviderGaps::default()
    }
}

fn split_string(parsed: Result<String, &'static str>) -> (Option<String>, Option<&'static str>) {
    match parsed {
        Ok(text) => (Some(text), None),
        Err(reason) => (None, Some(reason)),
    }
}

/// The (module, caller, slot[, mechanism]) join (spec §17.5):
/// last-wins repeats with completions/changes, per-process slot
/// separation, the 128-mechanism per-slot cap, the run-wide row
/// caps, departed-caller folding and the named gaps.
pub(crate) struct InfoJoin {
    providers: BTreeMap<ModuleId, ProviderInfo>,
    /// Caller-leading keys: a departed caller's rows retire as one
    /// bounded range instead of scanning the whole table. Snapshots
    /// sort back to module-leading order.
    tokens: BTreeMap<(CallerId, ModuleId, u64), TokenRow>,
    mechanisms: BTreeMap<(CallerId, ModuleId, u64, u64), MechanismRow>,
    gaps: ProviderGaps,
    /// Rows examined by departed-caller folds (work pin: each fold
    /// touches only its caller's slice, never the whole table).
    fold_visits: u64,
    /// Departed callers awaiting fold, in retire order.
    fold_queue: VecDeque<CallerId>,
    /// The in-progress departed fold and its resume position.
    fold_cursor: Option<InfoFoldCursor>,
    /// Queued plus in-progress departed callers: indexed enqueue
    /// membership, and the departed set the snapshots omit — a
    /// queued caller's rows read departed from enqueue time, before
    /// any fold slice reclaims them.
    fold_pending: BTreeSet<CallerId>,
    /// Live (token + mechanism) rows per caller, maintained at
    /// every insert and fold: the stop discloses deferred folds
    /// from these, never a pending scan.
    caller_rows: BTreeMap<CallerId, u64>,
    /// Rows still queued-but-unfolded over `fold_pending`,
    /// maintained with it: enqueue adds the caller's rows, folds
    /// subtract what they retire, and rows that land for a queued
    /// caller add on ingest.
    pending_rows: u64,
}

/// One departed caller's in-progress fold (spec §17.5): token rows
/// first, then mechanism rows, each as a resumable caller-bounded
/// range. `after` is the last retired key (exclusive resume
/// point), or `None` before the phase's first key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InfoFoldCursor {
    caller: CallerId,
    phase: InfoFoldPhase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InfoFoldPhase {
    Tokens {
        after: Option<(CallerId, ModuleId, u64)>,
    },
    Mechanisms {
        after: Option<(CallerId, ModuleId, u64, u64)>,
    },
}

impl InfoJoin {
    pub(crate) fn new() -> Self {
        Self {
            providers: BTreeMap::new(),
            tokens: BTreeMap::new(),
            mechanisms: BTreeMap::new(),
            gaps: ProviderGaps::default(),
            fold_visits: 0,
            fold_queue: VecDeque::new(),
            fold_cursor: None,
            fold_pending: BTreeSet::new(),
            caller_rows: BTreeMap::new(),
            pending_rows: 0,
        }
    }

    /// One info endpoint whose slot set is not exactly one info
    /// function keeps its usage entry (attach-side count).
    pub(crate) fn note_aliased_endpoint(&mut self) {
        self.gaps.aliased = self.gaps.aliased.saturating_add(1);
    }

    /// One endpoint/group whose info return link deferred on EMFILE
    /// (attach-side count).
    pub(crate) fn note_return_deferred(&mut self) {
        self.gaps.return_deferred = self.gaps.return_deferred.saturating_add(1);
    }

    /// One info endpoint downgraded to usage-only by the
    /// uretprobe-vs-seccomp refusal (spec §17.4).
    pub(crate) fn note_return_refused_hazard(&mut self) {
        self.gaps.return_refused_hazard = self.gaps.return_refused_hazard.saturating_add(1);
    }

    /// Queue one departed caller's rows for folding, like the
    /// caller registry folds departed edges into `departed_use`.
    /// Idempotent: a caller already queued or folding queues once
    /// (indexed membership, never a queue scan). The caller's rows
    /// read departed from here on, before any fold slice runs.
    pub(crate) fn enqueue_fold(&mut self, caller: CallerId) {
        if !self.fold_pending.insert(caller) {
            return;
        }
        self.pending_rows = self
            .pending_rows
            .saturating_add(self.caller_rows.get(&caller).copied().unwrap_or(0));
        self.fold_queue.push_back(caller);
    }

    /// One fresh token/mechanism row for `caller`: the per-caller
    /// count and, for a queued departure, the pending total grow by
    /// one. Repeats of an existing row never reach here.
    fn note_row_added(&mut self, caller: CallerId) {
        self.caller_rows
            .entry(caller)
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);
        if self.fold_pending.contains(&caller) {
            self.pending_rows = self.pending_rows.saturating_add(1);
        }
    }

    /// `retired` rows of `caller` folded away: the per-caller count
    /// and the pending total shrink by as much.
    fn note_rows_folded(&mut self, caller: CallerId, retired: u64) {
        if let Some(count) = self.caller_rows.get_mut(&caller) {
            *count = count.saturating_sub(retired);
        }
        self.pending_rows = self.pending_rows.saturating_sub(retired);
    }

    /// Retire up to `bound` queued departed rows through the
    /// resumable per-caller range cursor, oldest caller first.
    /// Returns whether more rows remain queued. Rows retire with
    /// their counts landing in the named departed gaps; rows of
    /// live callers never merge (slot ids are per-process), so
    /// values leave with the row and only the folded row counts
    /// survive. Missing callers fold nothing and count nothing, but
    /// every phase probe still charges one credit even when it finds
    /// no rows, so an empty-caller queue drains bounded prefixes,
    /// never the whole queue in one step. Snapshots omit queued
    /// callers' rows throughout; folds complete over subsequent
    /// calls.
    pub(crate) fn fold_step(&mut self, bound: usize) -> bool {
        use std::ops::Bound::{Excluded, Included};
        let mut remaining = bound;
        while remaining > 0 {
            if self.fold_cursor.is_none() {
                let Some(caller) = self.fold_queue.pop_front() else {
                    return false;
                };
                self.fold_cursor = Some(InfoFoldCursor {
                    caller,
                    phase: InfoFoldPhase::Tokens { after: None },
                });
            }
            let Some(cursor) = self.fold_cursor else {
                return !self.fold_queue.is_empty();
            };
            // A phase that yields fewer keys than the remaining
            // allowance is exhausted (an empty take included) and
            // the cursor advances; a full take spends the allowance
            // and keeps the resume point after the last key taken.
            // An empty probe still charges one credit for the range
            // scan itself.
            let quota = remaining;
            match cursor.phase {
                InfoFoldPhase::Tokens { after } => {
                    let start = match after {
                        None => Included((cursor.caller, ModuleId(u32::MIN), u64::MIN)),
                        Some(key) => Excluded(key),
                    };
                    let end = Included((cursor.caller, ModuleId(u32::MAX), u64::MAX));
                    let keys: Vec<(CallerId, ModuleId, u64)> = self
                        .tokens
                        .range((start, end))
                        .take(quota)
                        .map(|(key, _)| *key)
                        .collect();
                    let took = keys.len();
                    self.fold_visits = self.fold_visits.saturating_add(took as u64);
                    for key in &keys {
                        self.tokens.remove(key);
                    }
                    self.gaps.tokens_departed =
                        self.gaps.tokens_departed.saturating_add(took as u64);
                    self.note_rows_folded(cursor.caller, took as u64);
                    remaining -= took.max(1);
                    if took < quota {
                        self.fold_cursor = Some(InfoFoldCursor {
                            caller: cursor.caller,
                            phase: InfoFoldPhase::Mechanisms { after: None },
                        });
                    } else if let Some(last) = keys.last() {
                        self.fold_cursor = Some(InfoFoldCursor {
                            caller: cursor.caller,
                            phase: InfoFoldPhase::Tokens { after: Some(*last) },
                        });
                    }
                }
                InfoFoldPhase::Mechanisms { after } => {
                    let start = match after {
                        None => Included((cursor.caller, ModuleId(u32::MIN), u64::MIN, u64::MIN)),
                        Some(key) => Excluded(key),
                    };
                    let end = Included((cursor.caller, ModuleId(u32::MAX), u64::MAX, u64::MAX));
                    let keys: Vec<(CallerId, ModuleId, u64, u64)> = self
                        .mechanisms
                        .range((start, end))
                        .take(quota)
                        .map(|(key, _)| *key)
                        .collect();
                    let took = keys.len();
                    self.fold_visits = self.fold_visits.saturating_add(took as u64);
                    for key in &keys {
                        self.mechanisms.remove(key);
                    }
                    self.gaps.mechanisms_departed =
                        self.gaps.mechanisms_departed.saturating_add(took as u64);
                    self.note_rows_folded(cursor.caller, took as u64);
                    remaining -= took.max(1);
                    if took < quota {
                        self.fold_pending.remove(&cursor.caller);
                        self.fold_cursor = None;
                        // Rows that landed for this caller after its
                        // ranges passed stay live and keep their
                        // per-caller count; only the pending total
                        // drops them with the caller.
                        let live = self.caller_rows.get(&cursor.caller).copied().unwrap_or(0);
                        self.pending_rows = self.pending_rows.saturating_sub(live);
                        if live == 0 {
                            self.caller_rows.remove(&cursor.caller);
                        }
                    } else if let Some(last) = keys.last() {
                        self.fold_cursor = Some(InfoFoldCursor {
                            caller: cursor.caller,
                            phase: InfoFoldPhase::Mechanisms { after: Some(*last) },
                        });
                    }
                }
            }
        }
        self.fold_cursor.is_some() || !self.fold_queue.is_empty()
    }

    /// Queued-but-unfolded departed folds: how many callers still
    /// pend and how many of their rows the stop has not reclaimed.
    /// The stop discloses this once instead of silently understating
    /// the departed counts — from the maintained per-caller counts,
    /// with no range probe even over thousands of empty callers.
    pub(crate) fn fold_deferred(&self) -> (u64, u64) {
        (self.fold_pending.len() as u64, self.pending_rows)
    }

    /// Fold one decoded record (with drain-resolved module,
    /// optionally resolved caller incarnation, and optional proved
    /// instance) into the join. Unavailable records publish no
    /// facts but count the named `info_fact_unavailable` gap, one
    /// per record however the caller resolved. Provider facts
    /// publish regardless of caller resolution; token and
    /// mechanism rows require a bound caller and refuse with the
    /// named counted `info_caller_unavailable` gap without one
    /// (unresolved or zero identity alike).
    pub(crate) fn ingest(
        &mut self,
        record: &InfoRecord,
        module: ModuleId,
        caller: Option<CallerId>,
        instance: Option<RegistryInstanceId>,
    ) {
        if record.status == INFO_STATUS_UNAVAILABLE {
            self.gaps.fact_unavailable = self.gaps.fact_unavailable.saturating_add(1);
            return;
        }
        match parse_info_payload(record) {
            InfoValues::Provider(values) => {
                let (manufacturer, manufacturer_reason) = split_string(values.manufacturer);
                let (description, description_reason) = split_string(values.description);
                self.providers.insert(
                    module,
                    ProviderInfo {
                        cryptoki_major: values.cryptoki_major,
                        cryptoki_minor: values.cryptoki_minor,
                        manufacturer,
                        manufacturer_reason,
                        description,
                        description_reason,
                        flags: values.flags,
                        library_major: values.library_major,
                        library_minor: values.library_minor,
                    },
                );
            }
            InfoValues::Token(values) => {
                let Some(caller) = caller else {
                    self.gaps.caller_unavailable = self.gaps.caller_unavailable.saturating_add(1);
                    return;
                };
                if record.task_cookie == 0 || record.exec_id == 0 {
                    self.gaps.caller_unavailable = self.gaps.caller_unavailable.saturating_add(1);
                    return;
                }
                let key = (caller, module, record.slot);
                let fresh = !self.tokens.contains_key(&key);
                if fresh && self.tokens.len() >= INFO_MAX_TOKEN_ROWS {
                    self.gaps.tokens_refused = self.gaps.tokens_refused.saturating_add(1);
                    return;
                }
                let (manufacturer, manufacturer_reason) = split_string(values.manufacturer);
                let (model, model_reason) = split_string(values.model);
                if fresh {
                    self.note_row_added(caller);
                }
                let row = self.tokens.entry(key).or_insert_with(|| TokenRow {
                    module,
                    caller,
                    slot: record.slot,
                    manufacturer: None,
                    manufacturer_reason: None,
                    model: None,
                    model_reason: None,
                    hardware_major: 0,
                    hardware_minor: 0,
                    firmware_major: 0,
                    firmware_minor: 0,
                    flags: 0,
                    pin_min_len: 0,
                    pin_max_len: 0,
                    completions: 0,
                    changes: 0,
                    instance: None,
                });
                row.completions = row.completions.saturating_add(1);
                let changed = row.manufacturer != manufacturer
                    || row.manufacturer_reason != manufacturer_reason
                    || row.model != model
                    || row.model_reason != model_reason
                    || row.hardware_major != values.hardware_major
                    || row.hardware_minor != values.hardware_minor
                    || row.firmware_major != values.firmware_major
                    || row.firmware_minor != values.firmware_minor
                    || row.flags != values.flags
                    || row.pin_min_len != values.pin_min_len
                    || row.pin_max_len != values.pin_max_len;
                // First observation sets the value (changes 0): a
                // fresh row has completions 1 here.
                if changed && row.completions > 1 {
                    row.changes = row.changes.saturating_add(1);
                }
                row.manufacturer = manufacturer;
                row.manufacturer_reason = manufacturer_reason;
                row.model = model;
                row.model_reason = model_reason;
                row.hardware_major = values.hardware_major;
                row.hardware_minor = values.hardware_minor;
                row.firmware_major = values.firmware_major;
                row.firmware_minor = values.firmware_minor;
                row.flags = values.flags;
                row.pin_min_len = values.pin_min_len;
                row.pin_max_len = values.pin_max_len;
                // Attribution sticks once proved: a later unproven
                // poll never clears it.
                if instance.is_some() {
                    row.instance = instance;
                }
            }
            InfoValues::Mechanism(values) => {
                let Some(caller) = caller else {
                    self.gaps.caller_unavailable = self.gaps.caller_unavailable.saturating_add(1);
                    return;
                };
                if record.task_cookie == 0 || record.exec_id == 0 {
                    self.gaps.caller_unavailable = self.gaps.caller_unavailable.saturating_add(1);
                    return;
                }
                let key = (caller, module, record.slot, record.mechanism);
                let fresh = !self.mechanisms.contains_key(&key);
                if fresh {
                    let slot_reporters = self
                        .mechanisms
                        .range(
                            (caller, module, record.slot, u64::MIN)
                                ..=(caller, module, record.slot, u64::MAX),
                        )
                        .count();
                    if slot_reporters >= INFO_MAX_MECHANISMS_PER_SLOT {
                        self.gaps.mechanism_refused = self.gaps.mechanism_refused.saturating_add(1);
                        return;
                    }
                    if self.mechanisms.len() >= INFO_MAX_MECHANISM_ROWS {
                        self.gaps.mechanisms_refused =
                            self.gaps.mechanisms_refused.saturating_add(1);
                        return;
                    }
                }
                if fresh {
                    self.note_row_added(caller);
                }
                let row = self.mechanisms.entry(key).or_insert_with(|| MechanismRow {
                    module,
                    caller,
                    slot: record.slot,
                    mechanism: record.mechanism,
                    min_key_size: 0,
                    max_key_size: 0,
                    flags: 0,
                    completions: 0,
                    changes: 0,
                    instance: None,
                });
                row.completions = row.completions.saturating_add(1);
                let changed = row.min_key_size != values.min_key_size
                    || row.max_key_size != values.max_key_size
                    || row.flags != values.flags;
                if changed && row.completions > 1 {
                    row.changes = row.changes.saturating_add(1);
                }
                row.min_key_size = values.min_key_size;
                row.max_key_size = values.max_key_size;
                row.flags = values.flags;
                if instance.is_some() {
                    row.instance = instance;
                }
            }
        }
    }

    /// Test-only terminal projection: the join's finished view.
    /// Production renders streaming views from [`InfoJoin::snapshot`].
    #[cfg(test)]
    pub(crate) fn finish(self) -> (BTreeMap<ModuleId, ProviderInfo>, ProviderObservations) {
        self.snapshot()
    }

    /// A non-destructive projection: the per-module provider facts
    /// plus the run-wide token/mechanism rows and gaps. The session
    /// renders streaming views from snapshots while the capture
    /// still runs; the terminal view finishes the join. Rows of
    /// queued-but-unfolded departed callers read departed, never
    /// live, from enqueue time — a stop right after retirement
    /// cannot publish them.
    pub(crate) fn snapshot(&self) -> (BTreeMap<ModuleId, ProviderInfo>, ProviderObservations) {
        // Caller-leading storage, module-leading output: restore the
        // deterministic (module, caller, slot[, mechanism]) order.
        let mut tokens: Vec<TokenRow> = self
            .tokens
            .values()
            .filter(|row| !self.fold_pending.contains(&row.caller))
            .cloned()
            .collect();
        tokens.sort_by_key(|row| (row.module, row.caller, row.slot));
        let mut mechanisms: Vec<MechanismRow> = self
            .mechanisms
            .values()
            .filter(|row| !self.fold_pending.contains(&row.caller))
            .cloned()
            .collect();
        mechanisms.sort_by_key(|row| (row.module, row.caller, row.slot, row.mechanism));
        (
            self.providers.clone(),
            ProviderObservations {
                tokens,
                mechanisms,
                gaps: self.gaps.clone(),
            },
        )
    }
}

fn refused_string_json(
    map: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    value: &Option<String>,
    reason: &Option<&'static str>,
) {
    map.insert(
        key.to_string(),
        value
            .clone()
            .map(serde_json::Value::from)
            .unwrap_or(serde_json::Value::Null),
    );
    if let Some(reason) = reason {
        map.insert(
            format!("{key}_reason"),
            serde_json::Value::String((*reason).to_string()),
        );
    }
}

/// `modules[].provider_info` JSON (section version 8).
pub(crate) fn provider_info_json(info: &ProviderInfo) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "cryptoki_major".to_string(),
        serde_json::Value::from(info.cryptoki_major),
    );
    map.insert(
        "cryptoki_minor".to_string(),
        serde_json::Value::from(info.cryptoki_minor),
    );
    refused_string_json(
        &mut map,
        "manufacturer",
        &info.manufacturer,
        &info.manufacturer_reason,
    );
    refused_string_json(
        &mut map,
        "description",
        &info.description,
        &info.description_reason,
    );
    map.insert("flags".to_string(), serde_json::Value::from(info.flags));
    map.insert(
        "library_major".to_string(),
        serde_json::Value::from(info.library_major),
    );
    map.insert(
        "library_minor".to_string(),
        serde_json::Value::from(info.library_minor),
    );
    serde_json::Value::Object(map)
}

fn token_row_json(row: &TokenRow) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "module".to_string(),
        serde_json::Value::from(row.module.label()),
    );
    map.insert(
        "caller".to_string(),
        serde_json::Value::from(row.caller.label()),
    );
    map.insert("slot".to_string(), serde_json::Value::from(row.slot));
    refused_string_json(
        &mut map,
        "manufacturer",
        &row.manufacturer,
        &row.manufacturer_reason,
    );
    refused_string_json(&mut map, "model", &row.model, &row.model_reason);
    map.insert(
        "hardware_major".to_string(),
        serde_json::Value::from(row.hardware_major),
    );
    map.insert(
        "hardware_minor".to_string(),
        serde_json::Value::from(row.hardware_minor),
    );
    map.insert(
        "firmware_major".to_string(),
        serde_json::Value::from(row.firmware_major),
    );
    map.insert(
        "firmware_minor".to_string(),
        serde_json::Value::from(row.firmware_minor),
    );
    map.insert("flags".to_string(), serde_json::Value::from(row.flags));
    map.insert(
        "pin_min_len".to_string(),
        serde_json::Value::from(row.pin_min_len),
    );
    map.insert(
        "pin_max_len".to_string(),
        serde_json::Value::from(row.pin_max_len),
    );
    map.insert(
        "completions".to_string(),
        serde_json::Value::from(row.completions),
    );
    map.insert("changes".to_string(), serde_json::Value::from(row.changes));
    if let Some(instance) = row.instance {
        map.insert(
            "instance".to_string(),
            serde_json::Value::from(instance.label()),
        );
    }
    serde_json::Value::Object(map)
}

fn mechanism_row_json(row: &MechanismRow) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "module".to_string(),
        serde_json::Value::from(row.module.label()),
    );
    map.insert(
        "caller".to_string(),
        serde_json::Value::from(row.caller.label()),
    );
    map.insert("slot".to_string(), serde_json::Value::from(row.slot));
    map.insert(
        "mechanism".to_string(),
        serde_json::Value::from(row.mechanism),
    );
    map.insert(
        "min_key_size".to_string(),
        serde_json::Value::from(row.min_key_size),
    );
    map.insert(
        "max_key_size".to_string(),
        serde_json::Value::from(row.max_key_size),
    );
    map.insert("flags".to_string(), serde_json::Value::from(row.flags));
    map.insert(
        "completions".to_string(),
        serde_json::Value::from(row.completions),
    );
    map.insert("changes".to_string(), serde_json::Value::from(row.changes));
    if let Some(instance) = row.instance {
        map.insert(
            "instance".to_string(),
            serde_json::Value::from(instance.label()),
        );
    }
    serde_json::Value::Object(map)
}

/// Top-level `provider_observations` JSON (section version 8).
pub(crate) fn provider_observations_json(observations: &ProviderObservations) -> serde_json::Value {
    let mut gaps = Vec::new();
    for (reason, count) in observations.gaps.ordered() {
        if count > 0 {
            gaps.push(serde_json::json!({"reason": reason, "count": count}));
        }
    }
    serde_json::json!({
        "version": PROVIDER_OBSERVATIONS_VERSION,
        "tokens": observations.tokens.iter().map(token_row_json).collect::<Vec<_>>(),
        "mechanisms": observations.mechanisms.iter().map(mechanism_row_json).collect::<Vec<_>>(),
        "gaps": gaps,
    })
}

#[cfg(test)]
#[path = "tests/provider_info_tests.rs"]
mod provider_info_tests;

#[cfg(test)]
#[path = "provider_info/test_helpers.rs"]
mod test_helpers;

#[cfg(test)]
#[path = "provider_info/tests.rs"]
mod tests;
