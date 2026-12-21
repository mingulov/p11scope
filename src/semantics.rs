//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Semantic state machine: turns a stream of completed `Event`s into
//! meaning — mechanisms, session lifecycle, logins, per-function counts —
//! while pseudonymizing every session handle as it is consumed. Raw
//! handles live only in the in-memory maps below; no accessor on `State`
//! returns one.

use crate::attach::CapturePolicy;
use crate::plan::{AttachPlan, ModuleId};
#[cfg(test)]
use p11scope_ebpf_common::MECH_NONE;
use p11scope_ebpf_common::{
    Event, FUNCTION_NONE, LATENCY_BUCKETS, SESSION_NONE, USER_TYPE_NONE, bucket_of, capture,
    direct, event_type, lifecycle, operation, semantic_flags, shape, transition,
};
use pkcs11_types::CkRv;
use std::collections::{BTreeMap, BTreeSet};

/// Aggregate stats for one mechanism id, kept **verbatim** as `u64` —
/// vendor ids like `0x80001042` must survive unchanged.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct MechStat {
    pub calls: u64,
    pub errors: u64,
    pub buckets: [u64; LATENCY_BUCKETS],
    pub total_ns: u64,
    pub max_ns: u64,
    /// Operation categories (`"sign"`, `"encrypt"`, ...) this mechanism id
    /// was seen initializing, derived from the `*Init` function name(s)
    /// at the slot that recorded it. A set, not a scalar: the same
    /// mechanism id can legally serve more than one operation kind.
    pub ops: BTreeSet<String>,
    /// Distinct decoded parameter combinations observed on `*Init` calls
    /// for this mechanism, keyed by `(shape code, p0, p1, p2)` with each
    /// combination's occurrence count. A map, not a single "latest" or
    /// averaged value: migration assessment needs the actual combos a
    /// mechanism was driven with, not a summary that could hide a
    /// weaker one. Only entries whose decode applied (`shape !=
    /// shape::NONE`) are recorded here.
    pub param_combos: BTreeMap<(u32, u64, u64, u64), u64>,
    /// `*Init` calls for this mechanism whose parameter decode did not
    /// apply (`Event::shape == shape::NONE`). Combined with
    /// `param_combos` being non-empty (this mechanism id *did* decode
    /// successfully at least once this capture), a nonzero count here is
    /// evidence of an inconsistent/failed decode on some calls — see
    /// `State::shape_decode_failures`. When `param_combos` is empty this
    /// mechanism simply has no decodable shape (or none observed), which
    /// is not a failure.
    pub init_no_shape: u64,
    /// The Detailed return path published this id with
    /// `capture::MECHANISM_UNREGISTERED`: outside `MECH_SHAPE`, so no
    /// registry membership and no parameter shape, but the id and its
    /// call/error counts are published. Sticky once set: membership is
    /// fixed for the capture, so a later observation without the bit
    /// would indicate a producer bug, surfaced as unregistered.
    pub unregistered: bool,
    /// Per-provider partition of this row's `calls`/`errors`: sole-owner
    /// module id -> calls/errors observed on that module's slots, using
    /// the row's own error rule (nonzero non-PENDING `rv`: PENDING
    /// diverts to the async queue upstream and its completion is
    /// recorded once with the final `rv`). Each new key takes
    /// one key from the shared state budget, like
    /// `param_combos` entries; observations on slots with no sole owner
    /// count in the row but in no cell, so the cells sum to at most the
    /// row totals. Living inside the row keeps the breakdown inseparable
    /// from it: purge and reconciliation drop both together, and a cell
    /// can never outlive its row.
    pub by_module: BTreeMap<ModuleId, MechCallStat>,
    /// At least one observation arrived through a standard-layout-only
    /// slot (scan layout evidence, no manifest). JSON renders the
    /// attribution basis from this and `attributed_confirmed`.
    pub attributed_standard_layout: bool,
    /// At least one observation arrived through a manifest/confirmed
    /// (or synthetic confirmed) slot.
    pub attributed_confirmed: bool,
}

#[cfg(test)]
mod corrective_tests;

/// Aggregate stats for one template-bearing operation (`C_FindObjectsInit`,
/// `C_CreateObject`, `C_GenerateKey`, ...), keyed by attach slot — the same
/// grouping `functions[]` uses, so an aliased slot's calls stay one entry.
/// Carries only what the application *asked for*: attribute types and the
/// policy-boolean allowlist observed on those templates, never a value
/// beyond the allowlisted booleans, and never the key's effective policy
/// (see module docs on the requested-vs-effective distinction).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TemplateStat {
    /// Every distinct function name resolving to this slot.
    pub names: Vec<String>,
    pub aliased: bool,
    /// `public`/`private` for the two C_GenerateKeyPair templates.
    pub role: Option<&'static str>,
    /// Union of attribute *types* requested across every observed call.
    pub attr_types: BTreeSet<u64>,
    /// Bit set (`attr_bool` positions) => this policy-boolean attribute
    /// was observed present-and-true on at least one call.
    pub bools_true: u32,
    /// Bit set => observed present-and-false on at least one call.
    /// Independent of `bools_true`: a bit can be set in both when
    /// different calls asked for different values, and that is
    /// legitimate, distinguishable evidence, not an error.
    pub bools_false: u32,
    /// True when any observed call had `attr_total > attr_count`: either
    /// the template had more entries than the capture's per-event cap
    /// (`MAX_ATTRS`), or the in-kernel walk stopped early on a
    /// `bpf_probe_read_user` failure (an unreadable `pTemplate`/entry) —
    /// both leave `attr_count` short of `attr_total`, and this field does
    /// not distinguish which. Either way it is lost evidence: some
    /// attribute types the application requested were not captured.
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionStats {
    pub opened: u64,
    pub inherited: u64,
    pub closed: u64,
    pub async_opened: u64,
    pub peak_concurrent: u64,
}

/// Calls/errors attributed to one mechanism id, scoped to one partition —
/// a `CgroupStat::mechanisms` entry or a `MechStat::by_module` cell.
/// Deliberately a smaller sibling of `MechStat`, not that type reused: a
/// scoped breakdown only needs to answer "how much of this partition's
/// traffic used this mechanism", not carry its own latency histogram or
/// parameter combos (those stay capture-wide in `State::mechanisms`, the
/// single source for them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MechCallStat {
    pub calls: u64,
    pub errors: u64,
    /// The Detailed return path published this id with
    /// `capture::MECHANISM_UNREGISTERED` — the same sticky flag as
    /// the capture-wide row, so a scoped breakdown names registry
    /// membership too.
    pub unregistered: bool,
    /// At least one observation in this partition arrived through
    /// a standard-layout-only slot — the same sticky flags as the
    /// capture-wide row, scoped to the partition, so a per-cgroup
    /// breakdown names its own attribution basis instead of
    /// borrowing the merged root authority.
    pub attributed_standard_layout: bool,
    /// At least one observation in this partition arrived through
    /// a manifest/confirmed slot.
    pub attributed_confirmed: bool,
}

/// Aggregate stats for one `cgroup_id` — a directory inode number
/// (`docs/privacy/allowlist-v1.md`'s `cgroup_id` entry). Exists so one
/// node-wide attach over a cgroup shared by several containers/pods (e.g.
/// two containers sharing one overlay2 image layer, hence one inode) can
/// still be split back out per container in the report.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CgroupStat {
    /// Every event observed with this `cgroup_id`, regardless of kind —
    /// the same "every completed call" scope `functions[].calls` uses at
    /// the top level. Not expected to equal the sum of `mechanisms[]`
    /// below, for the same reason `mechanisms[].calls` doesn't sum to
    /// `functions[].calls` capture-wide: session-scoped operational calls
    /// are attributed by mechanism, not every event names one.
    pub calls: u64,
    pub errors: u64,
    /// Mechanism id -> calls/errors seen from this cgroup — the subset of
    /// `calls` above that a mechanism could be attributed to (an `*Init`
    /// call, or a later operational call on a session with an active
    /// mechanism).
    pub mechanisms: BTreeMap<u64, MechCallStat>,
    /// Calls counted for events whose process missed admission
    /// ([`State::reject_unadmitted`]), including a zero identity cookie,
    /// a zero pid, a stale exec generation, a full history registry, or
    /// a closed generation. A subset of `calls` above; the per-pod missed
    /// grouping renders from this.
    pub unadmitted: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ProcessKey {
    pub pid: u32,
    pub generation: u64,
    pub domain: u64,
    pub exec_id: u64,
}

impl PartialEq for ProcessKey {
    fn eq(&self, other: &Self) -> bool {
        self.identity() == other.identity()
    }
}
impl Eq for ProcessKey {}
impl PartialOrd for ProcessKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ProcessKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.identity().cmp(&other.identity())
    }
}
impl ProcessKey {
    // Domain zero is solely the existing legacy helper namespace. Actual
    // drains cannot admit it. Keep those helpers' distinct-PID test meaning.
    fn identity(self) -> (u64, u64, u64, u32) {
        (
            self.domain,
            self.generation,
            self.exec_id,
            if self.domain == 0 { self.pid } else { 0 },
        )
    }
    pub(crate) const fn history(domain: u64, cookie: u64, exec_id: u64, pid: u32) -> Self {
        Self {
            domain,
            generation: cookie,
            exec_id,
            pid,
        }
    }

    pub const fn from_pid(pid: u32) -> Self {
        Self {
            pid,
            generation: 0,
            domain: 0,
            exec_id: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SemanticEvidence {
    pub state_reconciliations: u64,
    pub session_cancel_ambiguities: u64,
    pub session_cancel_unknown_flags: u64,
    pub operation_state_imports: u64,
    pub auth_state_ambiguities: u64,
    pub semantic_capture_failures: u64,
    pub async_target_failures: u64,
    pub async_orphans: u64,
    pub async_duplicates: u64,
    pub async_evictions: u64,
    pub fork_state_ambiguities: u64,
    /// New semantic keys refused after the bounded per-capture budget was
    /// exhausted. Aggregate kernel counts remain authoritative.
    pub semantic_state_drops: u64,
    /// Mechanism observations shed because the per-id table already held
    /// [`MAX_MECHANISMS`] distinct ids: one count per shed observation,
    /// saturating, never silent. The shed id keeps no row and no
    /// cgroup/module cell. Shed observations bypass the shared budget;
    /// row calls plus this count account for every mechanism-bearing
    /// observation except those refused by the shared budget (counted
    /// in `semantic_state_drops`).
    pub mechanism_id_overflow: u64,
    /// Mechanism observations through standard-layout-only slots whose
    /// value is not an exact member of the registered CKM_* registry
    /// (controller ruling 2026-11-11 clause 2): counted here only, the
    /// number itself is never published and no row/cell is kept.
    pub unregistered_standard_layout_mechanisms: u64,
    /// Closed or unauthenticated history records omitted from semantic totals.
    pub semantic_history_drops: u64,
}

/// Reserved module id for a slot no single module owns — unknown, or claimed
/// by two or more modules. Ambiguous slots are `COUNT_ONLY`, so they emit no
/// session-scoped events; the reserved id exists so that if one ever did, its
/// handles could not alias a real module's.
const MODULE_UNRESOLVED: ModuleId = ModuleId(u32::MAX);

/// A session handle scoped to the module that issued it. A PKCS#11 proxy and
/// the backend provider it loads live in one process and each hand out their
/// own handle space, so the proxy's handle 5 is not the backend's handle 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SessionRef {
    module: ModuleId,
    handle: u64,
}

#[derive(Clone)]
struct SlotMeta {
    names: Vec<String>,
    aliased: bool,
    semantics: p11scope_ebpf_common::SlotSemantics,
    function_id: Option<u32>,
    fork_safe: bool,
    module: ModuleId,
    module_ids: Vec<ModuleId>,
    standard_layout: bool,
}

impl SlotMeta {
    fn session(&self, handle: u64) -> SessionRef {
        SessionRef {
            module: self.module,
            handle,
        }
    }
}

/// The one predicate every scoped query and sweep runs on: the `ProcessKey`
/// always has to match, and `Some(module)` narrows it to the handles that one
/// module issued. Defined once so `has_scope_state` and `retire_scope` cannot
/// drift into disagreeing about what "this scope's state" means.
fn scoped(
    process: ProcessKey,
    module: Option<ModuleId>,
) -> impl Fn(&ProcessKey, &SessionRef) -> bool {
    move |owner, session| *owner == process && module.is_none_or(|id| session.module == id)
}

/// The same scoping question for the async-id map, which is keyed by module
/// and carries its process on the record rather than in the key. Separate
/// because the key shape differs; shared between the query and the sweep for
/// the same reason `scoped` is.
fn scoped_detached(
    process: ProcessKey,
    module: Option<ModuleId>,
) -> impl Fn(&ModuleId, &Detached) -> bool {
    move |id, detached| detached.process == process && module.is_none_or(|m| *id == m)
}

#[derive(Clone, Copy)]
struct SessionInfo {
    pseudonym: u64,
    slot: u64,
    fork_safe: bool,
}

#[derive(Clone, Copy)]
struct Binding {
    mechanism: u64,
    fork_safe: bool,
    /// The binding Init carried `capture::MECHANISM_UNREGISTERED`.
    /// Operational calls attributed through this binding recreate the
    /// mechanism row (after a row purge) with the flag intact.
    unregistered: bool,
    /// The binding Init's slot held standard-layout-only authority.
    /// Publication of the bound value follows the slot that read
    /// the number, not the slot of a later operational call: a
    /// value gated at its Init must not escape through a confirmed
    /// operation, and a confirmed Init's vendor value must not be
    /// gated by a standard-layout operation.
    standard_layout: bool,
}

#[derive(Clone)]
struct Pending {
    event: Event,
    meta: SlotMeta,
    started_ns: u64,
    sequence: u64,
}

#[derive(Clone)]
struct Detached {
    pending: Pending,
    /// The session currently holding this async id. `None` means detached and
    /// joinable — `C_AsyncJoin` re-adopts it into another session — which is a
    /// live state, not a dead one.
    owner: Option<(ProcessKey, SessionRef)>,
    /// The process holding the id — the one that issued it, or the one a
    /// `C_AsyncJoin` handed it to. The map key is `(ModuleId, ...)` and a
    /// `ModuleId` is plan-global, so without this a floating record could not
    /// be told apart from another process's.
    ///
    /// Invariant: `owner.is_some() => owner.0 == process`. Both write sites —
    /// the `ASYNC_GET_ID` insert and the `ASYNC_JOIN` assignment — set the two
    /// together; `owner` is only ever cleared to `None`, never reassigned to a
    /// different process on its own.
    process: ProcessKey,
    /// F-75/E20 collision tombstone. Set when a second independent process
    /// proves the same `(module, slot, function, id)` key names two different
    /// operations (the standard leaves the identifier namespace
    /// module-dependent, so numeric equality is not identity). A tombstoned
    /// record refuses every join and completion with `async_orphans`
    /// evidence instead of attributing one owner's operation to another. The
    /// flag is inline on the existing bounded record — a collision adds zero
    /// keys — and dies with the scope's retirement or bounded eviction like
    /// any other detached record. One owner's cancel or close cannot clear
    /// it: withdrawing one claim does not disprove the other.
    collided: bool,
}

const OPERATIONS: [(u16, &str); 11] = [
    (operation::DIGEST, "digest"),
    (operation::SIGN, "sign"),
    (operation::VERIFY, "verify"),
    (operation::ENCRYPT, "encrypt"),
    (operation::DECRYPT, "decrypt"),
    (operation::SIGN_RECOVER, "sign_recover"),
    (operation::VERIFY_RECOVER, "verify_recover"),
    (operation::MESSAGE_ENCRYPT, "message_encrypt"),
    (operation::MESSAGE_DECRYPT, "message_decrypt"),
    (operation::MESSAGE_SIGN, "message_sign"),
    (operation::MESSAGE_VERIFY, "message_verify"),
];

const CKF_MESSAGE_ENCRYPT: u64 = 0x0000_0002;
const CKF_MESSAGE_DECRYPT: u64 = 0x0000_0004;
const CKF_MESSAGE_SIGN: u64 = 0x0000_0008;
const CKF_MESSAGE_VERIFY: u64 = 0x0000_0010;
const CKF_FIND_OBJECTS: u64 = 0x0000_0040;
const CKF_ENCRYPT: u64 = 0x0000_0100;
const CKF_DECRYPT: u64 = 0x0000_0200;
const CKF_DIGEST: u64 = 0x0000_0400;
const CKF_SIGN: u64 = 0x0000_0800;
const CKF_SIGN_RECOVER: u64 = 0x0000_1000;
const CKF_VERIFY: u64 = 0x0000_2000;
const CKF_VERIFY_RECOVER: u64 = 0x0000_4000;
const CKF_GENERATE: u64 = 0x0000_8000;
const CKF_GENERATE_KEY_PAIR: u64 = 0x0001_0000;
const CKF_WRAP: u64 = 0x0002_0000;
const CKF_UNWRAP: u64 = 0x0004_0000;
const CKF_DERIVE: u64 = 0x0008_0000;
const CKF_ENCAPSULATE: u64 = 0x1000_0000;
const CKF_DECAPSULATE: u64 = 0x2000_0000;
/// Known `C_SessionCancel` flag bits — shared with the per-edge
/// reducer so unknown-flag detection cannot diverge.
pub(crate) const KNOWN_CANCEL_FLAGS: u64 = CKF_MESSAGE_ENCRYPT
    | CKF_MESSAGE_DECRYPT
    | CKF_MESSAGE_SIGN
    | CKF_MESSAGE_VERIFY
    | CKF_FIND_OBJECTS
    | CKF_ENCRYPT
    | CKF_DECRYPT
    | CKF_DIGEST
    | CKF_SIGN
    | CKF_SIGN_RECOVER
    | CKF_VERIFY
    | CKF_VERIFY_RECOVER
    | CKF_GENERATE
    | CKF_GENERATE_KEY_PAIR
    | CKF_WRAP
    | CKF_UNWRAP
    | CKF_DERIVE
    | CKF_ENCAPSULATE
    | CKF_DECAPSULATE;
pub(crate) const MAX_PENDING: usize = 16_384;

/// Cap on exit-retired session tombstones: the live-thread bursts they
/// bridge are small (a leader exit with surviving threads is rare, and
/// each holds few sessions), while dead processes never consume. Past
/// the cap the lowest entry evicts with a counted eviction and its
/// late close degrades to `unmatched_closes` — still named, never
/// silent. Sized for bursts, not for remembering every dead session.
pub(crate) const MAX_RETIRED_SESSIONS: usize = 1024;
pub(crate) const MAX_STATE_KEYS: usize = 262_144;
/// Distinct mechanism ids the capture-wide per-id table holds: the same
/// 256 as the per-edge reducer's [`crate::semantics_edge::MAX_EDGE_MECHANISMS`].
/// A new id past the cap sheds its observation into
/// [`SemanticEvidence::mechanism_id_overflow`] (row, cgroup cell and
/// module cell all skipped), never silently and never by growing the table.
pub(crate) const MAX_MECHANISMS: usize = 256;

fn pid_of(ev: &Event) -> u32 {
    (ev.pid_tgid >> 32) as u32
}

/// Operation bits in a mask with their category names — shared with
/// the per-edge reducer like [`operation_name`].
pub(crate) fn operation_bits(mask: u16) -> impl Iterator<Item = (u16, &'static str)> {
    OPERATIONS
        .into_iter()
        .filter(move |(bit, _)| mask & bit != 0)
}

/// Operation category name for one `operation::*` bit — the SAME
/// names the capture-wide reducer records in `MechStat::ops`, shared
/// so the per-edge reducer (S1) cannot drift into a divergent
/// vocabulary. `None` for an unknown bit (never invented).
pub(crate) fn operation_name(bit: u16) -> Option<&'static str> {
    OPERATIONS
        .into_iter()
        .find_map(|(known, name)| (known == bit).then_some(name))
}

/// Direct-operation category name (`"generate_key"`, `"wrap"`, ...) —
/// shared with the per-edge reducer like [`operation_name`].
pub(crate) fn direct_name(value: u8) -> Option<&'static str> {
    match value {
        direct::GENERATE_KEY => Some("generate_key"),
        direct::GENERATE_KEY_PAIR => Some("generate_key_pair"),
        direct::WRAP => Some("wrap"),
        direct::UNWRAP => Some("unwrap"),
        direct::DERIVE => Some("derive"),
        direct::ENCAPSULATE => Some("encapsulate"),
        direct::DECAPSULATE => Some("decapsulate"),
        direct::WRAP_AUTHENTICATED => Some("wrap_authenticated"),
        direct::UNWRAP_AUTHENTICATED => Some("unwrap_authenticated"),
        _ => None,
    }
}

/// `C_SessionCancel` flag bit for one `direct::*` kind — shared with
/// the per-edge reducer like [`operation_name`].
pub(crate) fn direct_cancel_flag(value: u8) -> u64 {
    match value {
        direct::GENERATE_KEY => CKF_GENERATE,
        direct::GENERATE_KEY_PAIR => CKF_GENERATE_KEY_PAIR,
        direct::WRAP | direct::WRAP_AUTHENTICATED => CKF_WRAP,
        direct::UNWRAP | direct::UNWRAP_AUTHENTICATED => CKF_UNWRAP,
        direct::DERIVE => CKF_DERIVE,
        direct::ENCAPSULATE => CKF_ENCAPSULATE,
        direct::DECAPSULATE => CKF_DECAPSULATE,
        _ => 0,
    }
}

/// `C_SessionCancel` flags → operation mask — shared with the
/// per-edge reducer like [`operation_name`].
pub(crate) fn cancel_operation_mask(flags: u64) -> u16 {
    let mut mask = 0;
    for (flag, operation) in [
        (CKF_MESSAGE_ENCRYPT, operation::MESSAGE_ENCRYPT),
        (CKF_MESSAGE_DECRYPT, operation::MESSAGE_DECRYPT),
        (CKF_MESSAGE_SIGN, operation::MESSAGE_SIGN),
        (CKF_MESSAGE_VERIFY, operation::MESSAGE_VERIFY),
        (CKF_ENCRYPT, operation::ENCRYPT),
        (CKF_DECRYPT, operation::DECRYPT),
        (CKF_DIGEST, operation::DIGEST),
        (CKF_SIGN, operation::SIGN),
        (CKF_SIGN_RECOVER, operation::SIGN_RECOVER),
        (CKF_VERIFY, operation::VERIFY),
        (CKF_VERIFY_RECOVER, operation::VERIFY_RECOVER),
    ] {
        if flags & flag != 0 {
            mask |= operation;
        }
    }
    mask
}

enum MechanismCapture {
    Absent,
    Null,
    Unreadable,
    Value(u64),
}

/// Membership gate (controller ruling 2026-11-11 clause 2): a mechanism
/// value read through a standard-layout-only slot publishes only when
/// it is an exact member of the registered CKM_* registry (standard ids
/// plus the listed vendor ids, i.e. it has a registered name). Through
/// a manifest/confirmed slot every value publishes as before. The
/// authority is the reading slot's: direct/Init reads pass their own
/// slot's basis, operational calls pass the binding Init's.
fn mechanism_publishable(standard_layout_only: bool, mechanism: u64) -> bool {
    !standard_layout_only || crate::mechanism_names::mechanism_name(mechanism).is_some()
}

fn mechanism_capture(ev: &Event) -> MechanismCapture {
    match ev.capture & capture::MECHANISM_MASK {
        capture::MECHANISM_NULL => MechanismCapture::Null,
        capture::MECHANISM_UNREADABLE => MechanismCapture::Unreadable,
        capture::MECHANISM_VALUE => MechanismCapture::Value(ev.mechanism),
        _ => MechanismCapture::Absent,
    }
}

/// Pseudonymized semantic state. Raw handles and async ids remain private map keys.
pub struct State {
    policy: CapturePolicy,
    slots: Vec<Option<SlotMeta>>,
    reduced_histories: BTreeSet<ProcessKey>,
    next_pseudonym: BTreeMap<ProcessKey, u64>,
    open: BTreeMap<(ProcessKey, SessionRef), SessionInfo>,
    active_ops: BTreeMap<(ProcessKey, SessionRef, u16), Binding>,
    find_active: BTreeSet<(ProcessKey, SessionRef)>,
    inherited_ambiguous: BTreeSet<(ProcessKey, SessionRef)>,
    pending: BTreeMap<(ProcessKey, SessionRef, u32), Pending>,
    /// Async ids are only unique within one module's PKCS#11 slot, so the
    /// issuing module and loaded-object domain are part of the key here too.
    /// Processes in the SAME domain may still transfer custody by successful join.
    /// Independent processes colliding on one key do not overwrite each other:
    /// the second `ASYNC_GET_ID` tombstones the record (`Detached::collided`),
    /// which then refuses joins and completions instead of cross-attributing.
    detached: BTreeMap<(ModuleId, u64, u32, u64, u64), Detached>,
    sequence: u64,
    mechanisms: BTreeMap<u64, MechStat>,
    templates: BTreeMap<(u32, u8), TemplateStat>,
    logins: BTreeMap<u32, u64>,
    sessions: SessionStats,
    cgroups: BTreeMap<u64, CgroupStat>,
    /// Cgroup2 root for eager label retention (`/sys/fs/cgroup` in
    /// production, a fixture root in tests). `None` keeps the
    /// historical behavior: no paths retained, report-time
    /// resolution only.
    cgroup_label_root: Option<std::path::PathBuf>,
    /// Raw relative path retained at each cgroup id's first sighting
    /// within the current row lifetime, while its processes are alive.
    /// Bounded by the cgroup count, which shares the state key budget.
    /// Report-time resolution prefers the live path; this is the fallback
    /// for cgroups that were removed before the report (exited pods under
    /// churn). A purge retires these with the rows.
    cgroup_retained_paths: BTreeMap<u64, String>,
    orphan_ops: u64,
    unmatched_closes: u64,
    /// Pending and detached rows a batch retire swept while still
    /// unresolved: `pending_at_end` keeps naming them, so a freed
    /// process never silently clears the session-tracking gap its
    /// unfinished async calls left behind. Both the exit path and the
    /// exec-bump path feed this (the bump retires through the same
    /// batch sweep); only the history path predates it and is unchanged.
    exit_retired_pending: u64,
    /// Sessions an exit retire counted closed, kept as tombstones with
    /// their pseudonyms: a leader exit can precede live threads, and
    /// their late calls must still print `sess#N` while their closes
    /// must match (already counted) rather than count unmatched or
    /// double-close. Consumed by matching closes and by re-opens of the
    /// same handle; capped (dead processes never consume), with
    /// evictions counted for the A0 sampler. Never live state: excluded
    /// from scope queries, owner samples and purges.
    retired_sessions: BTreeMap<(ProcessKey, SessionRef), u64>,
    /// Retired tombstones evicted past [`MAX_RETIRED_SESSIONS`]. Their
    /// late closes degrade to `unmatched_closes` (still named); the
    /// count itself rides the A0 sampler, never the report.
    retired_session_evictions: u64,
    evidence: SemanticEvidence,
    mech_shapes: BTreeMap<u64, u32>,
    state_key_limit: usize,
    state_keys: usize,
    // Drop the anchor after all domain-indexed state.
    events_domain: Option<crate::events::EventsDomain>,
    /// E20 visit-count instrumentation (test-only): counts parent-op
    /// examinations during the last `fork_process` so scaling tests can
    /// assert linear visits without wall-time flakiness. Production builds
    /// carry no counter.
    #[cfg(test)]
    fork_op_visits: std::cell::Cell<u64>,
}

fn slot_metadata(plan: &AttachPlan) -> Vec<Option<SlotMeta>> {
    let mut slots = Vec::new();
    for slot in &plan.slots {
        let index = slot.index as usize;
        if index >= slots.len() {
            slots.resize_with(index + 1, || None);
        }
        slots[index] = Some(SlotMeta {
            names: slot.names.clone(),
            aliased: slot.aliased,
            semantics: plan.effective_semantics(slot),
            function_id: (slot.names.len() == 1)
                .then(|| crate::kinds::function_id(&slot.names[0]))
                .flatten(),
            fork_safe: slot.fork_safe,
            module: plan.module_of_slot(slot.index).unwrap_or(MODULE_UNRESOLVED),
            module_ids: slot.module_ids.clone(),
            standard_layout: plan.is_standard_layout_slot(slot.index),
        });
    }
    slots
}

fn slot_semantics_changed(previous: &SlotMeta, next: Option<&SlotMeta>) -> bool {
    let Some(next) = next else {
        return true;
    };
    // A COUNT_ONLY slot never feeds the reducer (`observe_process` returns
    // before any semantic state), so its function identity is presentation
    // only: `unknown` → `C_Sign` with COUNT_ONLY on both sides invalidates
    // nothing and is not a reconciliation (F-5).
    let count_only = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
    let presentation_only = previous.semantics == count_only && next.semantics == count_only;
    // The standard-layout basis is deliberately not compared: it
    // gates publication per observation and rows/bindings carry the
    // basis that read each value, so a basis flip invalidates no
    // recorded state — purging on it would let a lost or shifted
    // basis entry wipe every mechanism/login/cgroup row.
    previous.semantics != next.semantics
        || (!presentation_only && previous.function_id != next.function_id)
        || previous.fork_safe != next.fork_safe
        || previous.module != next.module
        || previous.module_ids != next.module_ids
}

impl State {
    pub fn new(plan: &AttachPlan) -> Self {
        Self::with_policy(plan, CapturePolicy::Allowlisted)
    }

    pub(crate) fn for_capture(
        plan: &AttachPlan,
        policy: CapturePolicy,
        domain: crate::events::EventsDomain,
    ) -> Self {
        let mut state = Self::with_policy(plan, policy);
        state.events_domain = Some(domain);
        state
    }

    pub(crate) fn accepts_domain(&self, domain: u64) -> bool {
        self.events_domain
            .as_ref()
            .is_none_or(|anchor| anchor.id() == domain)
    }

    pub fn with_policy(plan: &AttachPlan, policy: CapturePolicy) -> Self {
        Self::with_key_limit(plan, policy, MAX_STATE_KEYS)
    }

    #[cfg(test)]
    pub(crate) fn with_limit(plan: &AttachPlan, limit: usize) -> Self {
        Self::with_key_limit(plan, CapturePolicy::Allowlisted, limit)
    }

    fn with_key_limit(plan: &AttachPlan, policy: CapturePolicy, state_key_limit: usize) -> Self {
        Self {
            policy,
            events_domain: None,
            slots: slot_metadata(plan),
            reduced_histories: BTreeSet::new(),
            next_pseudonym: BTreeMap::new(),
            open: BTreeMap::new(),
            active_ops: BTreeMap::new(),
            find_active: BTreeSet::new(),
            inherited_ambiguous: BTreeSet::new(),
            pending: BTreeMap::new(),
            detached: BTreeMap::new(),
            sequence: 0,
            mechanisms: BTreeMap::new(),
            templates: BTreeMap::new(),
            logins: BTreeMap::new(),
            sessions: SessionStats::default(),
            cgroups: BTreeMap::new(),
            cgroup_label_root: None,
            cgroup_retained_paths: BTreeMap::new(),
            orphan_ops: 0,
            unmatched_closes: 0,
            exit_retired_pending: 0,
            retired_sessions: BTreeMap::new(),
            retired_session_evictions: 0,
            evidence: SemanticEvidence::default(),
            mech_shapes: BTreeMap::new(),
            state_key_limit,
            state_keys: 0,
            #[cfg(test)]
            fork_op_visits: std::cell::Cell::new(0),
        }
    }

    /// Replaces the plan snapshot used for future events. A descriptor or
    /// ownership change invalidates any semantic state that the old slot may
    /// have produced, so it is purged before this method returns.
    pub fn sync_plan(&mut self, plan: &AttachPlan) {
        let slots = slot_metadata(plan);
        let mut affected = BTreeSet::new();
        let mut hidden_ambiguity = false;
        for (index, previous) in self.slots.iter().enumerate() {
            let Some(previous) = previous else {
                continue;
            };
            let next = slots.get(index).and_then(Option::as_ref);
            hidden_ambiguity |= previous.semantics
                != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
                && next.is_some_and(|next| {
                    next.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
                })
                && plan.slots.get(index).is_some_and(|slot| {
                    slot.descriptor_index != 0
                        && slot.semantics != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
                        && slot.module_ids.len() < 2
                        && plan.slot_is_module_ambiguous(slot.index)
                });
            if slot_semantics_changed(previous, next) {
                affected.extend(previous.module_ids.iter().copied());
                if let Some(next) = next {
                    affected.extend(next.module_ids.iter().copied());
                }
            }
        }
        if hidden_ambiguity {
            affected.extend(
                self.slots
                    .iter()
                    .chain(&slots)
                    .flatten()
                    .flat_map(|slot| slot.module_ids.iter().copied()),
            );
        }
        self.slots = slots;
        self.purge_modules(&affected);
    }

    /// Removes state attached to the listed modules across every observed
    /// process without manufacturing close/reconciliation events. The
    /// derived semantic aggregates are intentionally cleared too: they
    /// are capture-wide aggregates, so retaining them could preserve
    /// facts from a downgraded descriptor. Kernel aggregate counters
    /// remain in their BPF maps.
    pub fn purge_modules(&mut self, modules: &BTreeSet<ModuleId>) {
        if modules.is_empty() {
            return;
        }
        let mut processes = BTreeSet::new();
        processes.extend(self.reduced_histories.iter().copied());
        processes.extend(self.next_pseudonym.keys().copied());
        processes.extend(self.open.keys().map(|(process, _)| *process));
        processes.extend(self.active_ops.keys().map(|(process, _, _)| *process));
        processes.extend(self.find_active.iter().map(|(process, _)| *process));
        processes.extend(self.inherited_ambiguous.iter().map(|(process, _)| *process));
        processes.extend(self.pending.keys().map(|(process, _, _)| *process));
        processes.extend(self.detached.values().map(|detached| detached.process));
        let mut changed = false;
        for process in processes {
            for module in modules {
                changed |= self.clear_scope(process, Some(*module), false) != 0;
            }
        }
        // Tombstones are per-session facts like the open rows: drop the
        // purged modules' share (a post-purge close must not match a
        // pre-purge tombstone once the aggregates below reset).
        let tombstones_before = self.retired_sessions.len();
        self.retired_sessions
            .retain(|(_, session), _| !modules.contains(&session.module));
        changed |= self.retired_sessions.len() != tombstones_before;
        changed |= !self.mechanisms.is_empty()
            || !self.templates.is_empty()
            || !self.logins.is_empty()
            || !self.cgroups.is_empty()
            || self.sessions != SessionStats::default()
            || self.orphan_ops != 0
            || self.unmatched_closes != 0;
        self.mechanisms.clear();
        self.templates.clear();
        self.logins.clear();
        self.cgroups.clear();
        // Retained sightings name rows: a purge retires them with the
        // rows, so a fresh row re-resolves instead of inheriting a
        // purged path.
        self.cgroup_retained_paths.clear();
        self.sessions = SessionStats::default();
        self.orphan_ops = 0;
        self.unmatched_closes = 0;
        // The retired gap count names pre-purge rows, like the aggregates
        // above; the purge's reconciliation names the reset.
        self.exit_retired_pending = 0;
        self.evidence.state_reconciliations = self
            .evidence
            .state_reconciliations
            .saturating_add(u64::from(changed));
    }

    // ponytail: admissions are a per-capture budget, widened to
    // 262,144 keys after kind churn exhausted 16K (only 98 of 451 pods
    // kept cgroup rows). Live entries (open sessions, active ops, find
    // state, per-process pseudonym counters) return their key to the
    // budget where they are removed, so short-lived churn cannot spend
    // it; report rows (histories, mechanisms, templates, logins,
    // cgroups) stay kept and stay counted. Revisit if long captures
    // routinely exhaust this bound with new report rows.
    //
    // The enforced limit, published so a report names its own budget.
    pub(crate) fn key_limit(&self) -> usize {
        self.state_key_limit
    }

    fn admit(&mut self, new_keys: usize) -> bool {
        if new_keys == 0 {
            return true;
        }
        match self.state_keys.checked_add(new_keys) {
            Some(total) if total <= self.state_key_limit => {
                self.state_keys = total;
                true
            }
            _ => {
                self.evidence.semantic_state_drops =
                    self.evidence.semantic_state_drops.saturating_add(1);
                false
            }
        }
    }

    /// Returns `freed` live-state keys to the admission budget. Callers
    /// pass the entries actually removed, so each live entry holds its
    /// key only while retained; saturating, so map surgery the budget
    /// never admitted cannot underflow it. Report rows are never
    /// released: they stay counted and — outside `purge_modules`
    /// reconciliation, which drops them without refund — kept.
    fn release_keys(&mut self, freed: usize) {
        self.state_keys = self.state_keys.saturating_sub(freed);
    }

    #[cfg(test)]
    fn retained_dynamic_keys(&self) -> usize {
        self.reduced_histories.len()
            + self.next_pseudonym.len()
            + self.open.len()
            + self.active_ops.len()
            + self.find_active.len()
            + self.inherited_ambiguous.len()
            + self.mechanisms.len()
            + self
                .mechanisms
                .values()
                .map(|stat| stat.param_combos.len())
                .sum::<usize>()
            + self
                .mechanisms
                .values()
                .map(|stat| stat.by_module.len())
                .sum::<usize>()
            + self.templates.len()
            + self
                .templates
                .values()
                .map(|stat| stat.attr_types.len())
                .sum::<usize>()
            + self.logins.len()
            + self.cgroups.len()
            + self
                .cgroups
                .values()
                .map(|stat| stat.mechanisms.len())
                .sum::<usize>()
    }

    pub fn set_mech_shapes(&mut self, mech_shapes: BTreeMap<u64, u32>) {
        self.mech_shapes = mech_shapes;
    }

    pub fn observe(&mut self, ev: &Event) {
        match ev.event_type {
            event_type::FORK => {
                self.fork_process(
                    ProcessKey::from_pid(pid_of(ev)),
                    ProcessKey::from_pid(ev.session as u32),
                );
                return;
            }
            event_type::FORK_INTO_CGROUP => return,
            _ => {}
        }
        let process = ProcessKey::from_pid(pid_of(ev));
        self.observe_process(process, ev);
    }

    /// Count-only CALL evidence without any handle/mechanism enrichment.
    pub(crate) fn reject_history(&mut self, ev: &Event) {
        self.evidence.semantic_history_drops =
            self.evidence.semantic_history_drops.saturating_add(1);
        if ev.event_type != event_type::CALL {
            return;
        }
        // E19: fuse admission probe + insert + update (3 lookups) into
        // probe + one insert-or-update (2). Admission still precedes
        // insertion; a refused cell counts nothing, as before.
        let is_new = !self.cgroups.contains_key(&ev.cgroup_id);
        if is_new {
            if self.admit(1) {
                let is_error = ev.rv != CkRv::OK.0 && ev.rv != CkRv::PENDING.0;
                self.cgroups.insert(
                    ev.cgroup_id,
                    CgroupStat {
                        calls: 1,
                        errors: u64::from(is_error),
                        mechanisms: BTreeMap::new(),
                        unadmitted: 0,
                    },
                );
                self.note_cgroup_sighting(ev.cgroup_id);
            }
        } else if let Some(cg) = self.cgroups.get_mut(&ev.cgroup_id) {
            cg.calls = cg.calls.saturating_add(1);
            if ev.rv != CkRv::OK.0 && ev.rv != CkRv::PENDING.0 {
                cg.errors = cg.errors.saturating_add(1);
            }
        }
    }

    /// Cgroup2 root for eager label retention. Production passes
    /// `/sys/fs/cgroup` once, before the capture loop; tests pass a
    /// fixture root.
    pub(crate) fn set_cgroup_label_root(&mut self, root: std::path::PathBuf) {
        self.cgroup_label_root = Some(root);
    }

    /// Raw relative path retained at `cgroup_id`'s first sighting, if
    /// a label root is set and the cgroup existed then. Report-time
    /// resolution prefers the live path; this is the fallback for
    /// cgroups removed before the report.
    pub(crate) fn retained_cgroup_path(&self, cgroup_id: u64) -> Option<String> {
        self.cgroup_label_root.as_ref()?;
        self.cgroup_retained_paths.get(&cgroup_id).cloned()
    }

    /// Count-only CALL evidence for an event whose process missed
    /// admission (including a zero identity cookie, a zero pid, a stale
    /// exec generation, a full history registry, or a closed generation):
    /// like [`State::reject_history`], plus the row's `unadmitted` mark
    /// for the per-pod missed grouping.
    /// Foreign-domain rejections keep using [`State::reject_history`];
    /// they are not admission misses.
    pub(crate) fn reject_unadmitted(&mut self, ev: &Event) {
        self.reject_history(ev);
        // Mark the row the rejection just counted (CALL only; a
        // refused cell has no row to mark).
        if ev.event_type == event_type::CALL
            && let Some(row) = self.cgroups.get_mut(&ev.cgroup_id)
        {
            row.unadmitted = row.unadmitted.saturating_add(1);
        }
    }

    /// Retain `cgroup_id`'s current path at first sighting within the
    /// current row lifetime, while its processes are alive. Best effort:
    /// without a label root nothing is retained; an unresolvable id
    /// retains nothing; an already retained id keeps its first path
    /// (first sighting wins, and report time prefers the live path
    /// anyway). Purges clear these with the rows.
    fn note_cgroup_sighting(&mut self, cgroup_id: u64) {
        if self.cgroup_retained_paths.contains_key(&cgroup_id) {
            return;
        }
        let Some(root) = self.cgroup_label_root.clone() else {
            return;
        };
        if let Some(path) = crate::scope::label(&root, cgroup_id) {
            self.cgroup_retained_paths.insert(cgroup_id, path);
        }
    }

    /// Reduces one admitted CALL. Returns whether this call opened a
    /// session (moved the process's pseudonym counter): the caller
    /// stashes the new counter on the never-freed history task, so a
    /// later reopen reseeds from it instead of relabeling from `#1`.
    pub fn observe_process(&mut self, process: ProcessKey, ev: &Event) -> bool {
        if !self.accepts_domain(process.domain) {
            self.reject_history(ev);
            return false;
        }
        if !self.reduced_histories.contains(&process) && self.admit(1) {
            self.reduced_histories.insert(process);
        }
        let meta = self.slots.get(ev.slot as usize).and_then(Clone::clone);
        // E19: same fused cgroup admission as `reject_history` (2 lookups,
        // not 3). A refused cell skips counting but never gates the
        // semantic path below.
        let is_new_cgroup = !self.cgroups.contains_key(&ev.cgroup_id);
        if is_new_cgroup {
            if self.admit(1) {
                let is_error = ev.rv != CkRv::OK.0 && ev.rv != CkRv::PENDING.0;
                self.cgroups.insert(
                    ev.cgroup_id,
                    CgroupStat {
                        calls: 1,
                        errors: u64::from(is_error),
                        mechanisms: BTreeMap::new(),
                        unadmitted: 0,
                    },
                );
                self.note_cgroup_sighting(ev.cgroup_id);
            }
        } else if let Some(cg) = self.cgroups.get_mut(&ev.cgroup_id) {
            cg.calls += 1;
            if ev.rv != CkRv::OK.0 && ev.rv != CkRv::PENDING.0 {
                cg.errors += 1;
            }
        }
        let Some(meta) = meta else { return false };
        if meta.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY {
            return false;
        }

        if ev.session != SESSION_NONE
            && self
                .inherited_ambiguous
                .remove(&(process, meta.session(ev.session)))
        {
            self.release_keys(1);
            self.evidence.fork_state_ambiguities =
                self.evidence.fork_state_ambiguities.saturating_add(1);
        }
        if matches!(
            meta.semantics.lifecycle,
            lifecycle::ASYNC_COMPLETE | lifecycle::ASYNC_GET_ID | lifecycle::ASYNC_JOIN
        ) {
            self.observe_async(process, ev);
            return false;
        }
        if ev.rv == CkRv::PENDING.0 {
            self.queue_pending(process, ev, meta);
            return false;
        }
        self.apply_completed(process, ev, &meta, false)
    }

    fn apply_completed(
        &mut self,
        process: ProcessKey,
        ev: &Event,
        meta: &SlotMeta,
        was_pending: bool,
    ) -> bool {
        self.observe_templates(ev, meta);
        if (meta.semantics.transition == transition::INITIALIZE
            || meta.semantics.direct != direct::NONE)
            && (self.policy.uses_unsafe_decoders() || was_pending || ev.rv == CkRv::OK.0)
        {
            self.record_requested_mechanism(ev, meta);
        }
        if meta.semantics.lifecycle == lifecycle::LOGIN
            && ev.rv == CkRv::OK.0
            && ev.user_type != USER_TYPE_NONE
        {
            // E19: fused login admission (probe + entry, not probe +
            // insert + get_mut). Admission precedes insertion.
            let is_new = !self.logins.contains_key(&ev.user_type);
            if is_new && !self.admit(1) {
                // Refused cell counts nothing; fall through to lifecycle.
            } else {
                *self.logins.entry(ev.user_type).or_default() += 1;
            }
        }
        if self.reconcile_conclusive(process, ev, meta) {
            return false;
        }
        let opened = self.apply_lifecycle(process, ev, meta);
        if meta.semantics.transition == transition::INITIALIZE {
            self.apply_init(process, ev, meta);
        } else if meta.semantics.direct == direct::NONE && meta.semantics.operations != 0 {
            self.apply_operations(process, ev, meta);
        }
        opened
    }

    fn record_requested_mechanism(&mut self, ev: &Event, meta: &SlotMeta) {
        let MechanismCapture::Value(mechanism) = mechanism_capture(ev) else {
            return;
        };
        if !mechanism_publishable(meta.standard_layout, mechanism) {
            self.evidence.unregistered_standard_layout_mechanisms = self
                .evidence
                .unregistered_standard_layout_mechanisms
                .saturating_add(1);
            return;
        }
        // The per-id table cap precedes the shared budget: a new id past
        // 256 sheds here with its own named count, keeping no row and no
        // cgroup/module cell, instead of falling through to the generic
        // budget refusal below.
        if !self.mechanisms.contains_key(&mechanism) && self.mechanisms.len() >= MAX_MECHANISMS {
            self.evidence.mechanism_id_overflow =
                self.evidence.mechanism_id_overflow.saturating_add(1);
            return;
        }
        // E19: fuse the admission probe and the insert into one entry lookup.
        // Admission still precedes insertion; the `contains_key` decides the
        // budget before `entry` materializes the cell.
        let is_new = !self.mechanisms.contains_key(&mechanism);
        if is_new && !self.admit(1) {
            return;
        }
        let stat = self.mechanisms.entry(mechanism).or_default();
        stat.unregistered |= ev.capture & capture::MECHANISM_UNREGISTERED != 0;
        stat.attributed_standard_layout |= meta.standard_layout;
        stat.attributed_confirmed |= !meta.standard_layout;
        record_call(stat, ev);
        // E19: skip the `String` allocation when the operation name is
        // already recorded. `BTreeSet<String>::contains` borrows `&str`,
        // so the hot re-record path allocates nothing; output ordering
        // (BTreeSet) is unchanged.
        for (_, name) in operation_bits(meta.semantics.operations) {
            if !stat.ops.contains(name) {
                stat.ops.insert(name.to_owned());
            }
        }
        if let Some(name) = direct_name(meta.semantics.direct)
            && !stat.ops.contains(name)
        {
            stat.ops.insert(name.to_owned());
        }
        if self.policy.uses_unsafe_decoders() {
            let combo = (ev.shape, ev.p0, ev.p1, ev.p2);
            if ev.shape == shape::NONE {
                stat.init_no_shape += 1;
            } else if let Some(count) = stat.param_combos.get_mut(&combo) {
                *count += 1;
            } else {
                let _ = stat;
                if self.admit(1) {
                    self.mechanisms
                        .get_mut(&mechanism)
                        .unwrap()
                        .param_combos
                        .insert(combo, 1);
                }
            }
        }
        self.record_cgroup_mechanism(
            ev.cgroup_id,
            mechanism,
            ev.rv,
            ev.capture & capture::MECHANISM_UNREGISTERED != 0,
            meta.standard_layout,
            !meta.standard_layout,
        );
        self.record_module_mechanism(
            mechanism,
            meta.module,
            ev.rv,
            ev.capture & capture::MECHANISM_UNREGISTERED != 0,
            meta.standard_layout,
            !meta.standard_layout,
        );
    }

    fn apply_init(&mut self, process: ProcessKey, ev: &Event, meta: &SlotMeta) {
        if ev.rv != CkRv::OK.0 || ev.session == SESSION_NONE {
            return;
        }
        for (operation, _) in operation_bits(meta.semantics.operations) {
            let key = (process, meta.session(ev.session), operation);
            match mechanism_capture(ev) {
                MechanismCapture::Value(mechanism) => {
                    if self.active_ops.contains_key(&key) || self.admit(1) {
                        self.active_ops.insert(
                            key,
                            Binding {
                                mechanism,
                                fork_safe: meta.fork_safe,
                                unregistered: ev.capture & capture::MECHANISM_UNREGISTERED != 0,
                                standard_layout: meta.standard_layout,
                            },
                        );
                    }
                }
                MechanismCapture::Null => {
                    if self.active_ops.remove(&key).is_some() {
                        self.release_keys(1);
                    }
                    if meta.semantics.semantic_flags & semantic_flags::NULL_MECHANISM_CANCEL == 0 {
                        self.evidence.semantic_capture_failures =
                            self.evidence.semantic_capture_failures.saturating_add(1);
                    }
                }
                MechanismCapture::Unreadable | MechanismCapture::Absent => {
                    if self.active_ops.remove(&key).is_some() {
                        self.release_keys(1);
                    }
                }
            }
        }
    }

    fn apply_operations(&mut self, process: ProcessKey, ev: &Event, meta: &SlotMeta) {
        // One entry per attributed mechanism id; the flags OR-merge
        // across bindings (bindings for one id always agree in
        // production — membership is fixed per capture — so a set bit
        // anywhere wins, exactly like the sticky row flag). The
        // publication authority merges the same way: the value was
        // read by the binding Inits, so any confirmed Init publishes
        // it and only an all-standard-layout set is registry-gated.
        let mut mechanisms: BTreeMap<u64, (bool, bool, bool)> = BTreeMap::new();
        for (operation, _) in operation_bits(meta.semantics.operations) {
            match self
                .active_ops
                .get(&(process, meta.session(ev.session), operation))
            {
                Some(binding) => {
                    let flags = mechanisms
                        .entry(binding.mechanism)
                        .or_insert((false, false, false));
                    flags.0 |= binding.unregistered;
                    flags.1 |= binding.standard_layout;
                    flags.2 |= !binding.standard_layout;
                }
                None => self.orphan_ops += 1,
            }
        }
        for (mechanism, (unregistered, from_standard_layout, from_confirmed)) in mechanisms {
            if !mechanism_publishable(!from_confirmed, mechanism) {
                self.evidence.unregistered_standard_layout_mechanisms = self
                    .evidence
                    .unregistered_standard_layout_mechanisms
                    .saturating_add(1);
                continue;
            }
            // The per-id table cap precedes the shared budget here too: a
            // new id past 256 sheds entirely (no cgroup cell either —
            // unlike a budget refusal, which still records cgroup
            // attribution) with its own named count.
            if !self.mechanisms.contains_key(&mechanism) && self.mechanisms.len() >= MAX_MECHANISMS
            {
                self.evidence.mechanism_id_overflow =
                    self.evidence.mechanism_id_overflow.saturating_add(1);
                continue;
            }
            // E19: same fused admission-before-insertion as
            // `record_requested_mechanism`: one probe plus one entry. A
            // refused mechanism cell still records cgroup attribution,
            // exactly as before.
            let is_new = !self.mechanisms.contains_key(&mechanism);
            if is_new && !self.admit(1) {
                self.record_cgroup_mechanism(
                    ev.cgroup_id,
                    mechanism,
                    ev.rv,
                    unregistered,
                    from_standard_layout,
                    from_confirmed,
                );
                // No module cell here, unlike the cgroup cell: the
                // breakdown renders inside its row, so a cell without a
                // row could never reach output.
                continue;
            }
            let stat = self.mechanisms.entry(mechanism).or_default();
            stat.unregistered |= unregistered;
            stat.attributed_standard_layout |= from_standard_layout;
            stat.attributed_confirmed |= from_confirmed;
            record_call(stat, ev);
            self.record_cgroup_mechanism(
                ev.cgroup_id,
                mechanism,
                ev.rv,
                unregistered,
                from_standard_layout,
                from_confirmed,
            );
            self.record_module_mechanism(
                mechanism,
                meta.module,
                ev.rv,
                unregistered,
                from_standard_layout,
                from_confirmed,
            );
        }

        let retain = match meta.semantics.transition {
            transition::CONTINUE => ev.rv == CkRv::OK.0,
            transition::UPDATE_WITH_OUTPUT => {
                ev.rv == CkRv::OK.0 || ev.rv == CkRv::BUFFER_TOO_SMALL.0
            }
            transition::FINISH_WITH_OUTPUT => {
                ev.rv == CkRv::BUFFER_TOO_SMALL.0
                    || (ev.rv == CkRv::OK.0
                        && ev.capture & capture::OUTPUT_MASK == capture::OUTPUT_NULL)
            }
            transition::FINISH_ALWAYS => false,
            transition::RETAIN_ALWAYS => true,
            transition::FINISH_ON_SUCCESS => ev.rv != CkRv::OK.0,
            _ => true,
        };
        if !retain {
            for (operation, _) in operation_bits(meta.semantics.operations) {
                if self
                    .active_ops
                    .remove(&(process, meta.session(ev.session), operation))
                    .is_some()
                {
                    self.release_keys(1);
                }
            }
        }
    }

    fn reconcile_conclusive(&mut self, process: ProcessKey, ev: &Event, meta: &SlotMeta) -> bool {
        if ev.rv == CkRv::OPERATION_NOT_INITIALIZED.0 {
            let mut changed = false;
            for (operation, _) in operation_bits(meta.semantics.operations) {
                if self
                    .active_ops
                    .remove(&(process, meta.session(ev.session), operation))
                    .is_some()
                {
                    self.release_keys(1);
                    changed = true;
                }
            }
            if matches!(
                meta.semantics.lifecycle,
                lifecycle::FIND_OPERATION | lifecycle::FIND_FINAL
            ) && self
                .find_active
                .remove(&(process, meta.session(ev.session)))
            {
                self.release_keys(1);
                changed = true;
            }
            self.evidence.state_reconciliations = self
                .evidence
                .state_reconciliations
                .saturating_add(u64::from(changed));
            return true;
        }
        if matches!(ev.rv, 0x0000_00b0 | 0x0000_00b3) {
            let changed = self.retire_session(process, meta.session(ev.session));
            self.evidence.state_reconciliations = self
                .evidence
                .state_reconciliations
                .saturating_add(u64::from(changed));
            return true;
        }
        if ev.rv == CkRv::CRYPTOKI_NOT_INITIALIZED.0 {
            // One library says it was never initialized or is already
            // finalized. That is news about the module that answered, not
            // about any other module sharing the process — and an ambiguous
            // slot, whose module is `MODULE_UNRESOLVED`, gets to destroy
            // nothing rather than everything.
            let changed = self.retire_scope(process, Some(meta.module)) > 0;
            self.evidence.state_reconciliations = self
                .evidence
                .state_reconciliations
                .saturating_add(u64::from(changed));
            return true;
        }
        false
    }

    /// Returns whether this call opened a session (moved the
    /// process's pseudonym counter), for the history-task stash.
    fn apply_lifecycle(&mut self, process: ProcessKey, ev: &Event, meta: &SlotMeta) -> bool {
        let session = meta.session(ev.session);
        match meta.semantics.lifecycle {
            lifecycle::OPEN_SESSION if ev.rv == CkRv::OK.0 && ev.session != SESSION_NONE => {
                if self.retire_session(process, session) {
                    self.evidence.state_reconciliations =
                        self.evidence.state_reconciliations.saturating_add(1);
                }
                // A re-opened handle is a new session: drop any retired
                // tombstone, so a later duplicate close cannot match stale
                // state. Not a reconciliation — the old one already
                // counted closed at retire.
                self.retired_sessions.remove(&(process, session));
                let async_session = ev.capture & capture::ASYNC_SESSION != 0;
                self.sessions.opened = self.sessions.opened.saturating_add(1);
                self.sessions.async_opened = self
                    .sessions
                    .async_opened
                    .saturating_add(u64::from(async_session));
                let counter_new = !self.next_pseudonym.contains_key(&process);
                if self.admit(1 + usize::from(counter_new)) {
                    let counter = self.next_pseudonym.entry(process).or_default();
                    *counter += 1;
                    self.open.insert(
                        (process, session),
                        SessionInfo {
                            pseudonym: *counter,
                            slot: ev.slot_id,
                            fork_safe: meta.fork_safe,
                        },
                    );
                    self.update_peak();
                    true
                } else {
                    false
                }
            }
            lifecycle::CLOSE_SESSION if ev.rv == CkRv::OK.0 => {
                if !self.retire_session(process, session)
                    && self.retired_sessions.remove(&(process, session)).is_none()
                {
                    // Neither open nor exit-retired: genuinely unmatched.
                    // A retired tombstone matches silently instead — its
                    // close was already counted at retire, and recounting
                    // either side would double-count one session.
                    self.unmatched_closes += 1;
                }
                false
            }
            lifecycle::CLOSE_ALL_SESSIONS if ev.rv == CkRv::OK.0 => {
                // Only this module's sessions on that PKCS#11 slot id: another
                // module in the same process numbers its slots independently.
                let owned = scoped(process, Some(meta.module));
                let sessions: Vec<SessionRef> = self
                    .open
                    .iter()
                    .filter(|((owner, open), info)| owned(owner, open) && info.slot == ev.slot_id)
                    .map(|((_, open), _)| *open)
                    .collect();
                for session in sessions {
                    self.retire_session(process, session);
                }
                false
            }
            lifecycle::FINALIZE if ev.rv == CkRv::OK.0 => {
                // C_Finalize ends this module's Cryptoki. Another module in the
                // same process keeps its own sessions and operations.
                self.retire_scope(process, Some(meta.module));
                false
            }
            lifecycle::LOGIN => {
                self.apply_auth(process, ev, meta);
                false
            }
            lifecycle::LOGOUT => {
                self.apply_auth(process, ev, meta);
                false
            }
            lifecycle::FIND_INIT if ev.rv == CkRv::OK.0 => {
                let key = (process, session);
                if self.find_active.contains(&key) || self.admit(1) {
                    self.find_active.insert(key);
                }
                false
            }
            lifecycle::FIND_FINAL if ev.rv == CkRv::OK.0 => {
                if self.find_active.remove(&(process, session)) {
                    self.release_keys(1);
                }
                false
            }
            lifecycle::SESSION_CANCEL => {
                self.apply_session_cancel(process, ev, session);
                false
            }
            lifecycle::SET_OPERATION_STATE if ev.rv == CkRv::OK.0 => {
                self.clear_operations(process, session, u16::MAX);
                self.evidence.operation_state_imports =
                    self.evidence.operation_state_imports.saturating_add(1);
                false
            }
            _ => false,
        }
    }

    fn apply_auth(&mut self, process: ProcessKey, ev: &Event, meta: &SlotMeta) {
        // A context-specific login authenticates one operation context,
        // never the slot: exempt by lifecycle so both the `C_Login` and
        // the standard v3.0 `C_LoginUser` spellings preserve the slot.
        let context_specific = meta.semantics.lifecycle == lifecycle::LOGIN
            && ev.user_type == 2
            && ev.rv == CkRv::OK.0;
        if context_specific {
            return;
        }
        if ev.rv != CkRv::OK.0 && ev.rv != CkRv::PIN_LOCKED.0 {
            return;
        }
        let Some(slot) = self
            .open
            .get(&(process, meta.session(ev.session)))
            .map(|info| info.slot)
        else {
            return;
        };
        // The login applies to this module's sessions on that PKCS#11 slot;
        // another module's identically numbered slot is a different token.
        let owned = scoped(process, Some(meta.module));
        let sessions: Vec<SessionRef> = self
            .open
            .iter()
            .filter(|((owner, open), info)| owned(owner, open) && info.slot == slot)
            .map(|((_, open), _)| *open)
            .collect();
        let mut changed = false;
        for session in sessions {
            changed |= self.clear_session_state(process, session);
        }
        self.evidence.auth_state_ambiguities = self
            .evidence
            .auth_state_ambiguities
            .saturating_add(u64::from(changed));
    }

    fn apply_session_cancel(&mut self, process: ProcessKey, ev: &Event, session: SessionRef) {
        if ev.flags & !KNOWN_CANCEL_FLAGS != 0 {
            self.evidence.session_cancel_unknown_flags =
                self.evidence.session_cancel_unknown_flags.saturating_add(1);
        }
        let selected = (ev.flags & KNOWN_CANCEL_FLAGS).count_ones();
        if ev.rv == CkRv::OPERATION_CANCEL_FAILED.0 && selected > 1 {
            self.clear_selected(process, session, ev.flags);
            self.evidence.session_cancel_ambiguities =
                self.evidence.session_cancel_ambiguities.saturating_add(1);
        } else if ev.rv == CkRv::OK.0 {
            self.clear_selected(process, session, ev.flags);
        }
    }

    fn clear_selected(&mut self, process: ProcessKey, session: SessionRef, flags: u64) {
        self.clear_operations(process, session, cancel_operation_mask(flags));
        if flags & CKF_FIND_OBJECTS != 0 && self.find_active.remove(&(process, session)) {
            self.release_keys(1);
        }
        self.pending.retain(|(owner, handle, _), pending| {
            !(*owner == process
                && *handle == session
                && (pending.meta.semantics.operations & cancel_operation_mask(flags) != 0
                    || direct_cancel_flag(pending.meta.semantics.direct) & flags != 0
                    || (pending.meta.semantics.lifecycle == lifecycle::FIND_INIT
                        && flags & CKF_FIND_OBJECTS != 0)))
        });
        self.detached.retain(|_, detached| {
            // A tombstoned key outlives one owner's cancel: withdrawing one
            // claim cannot disprove the other, and dropping the record would
            // let a later join adopt whatever is re-minted under the key.
            if detached.collided {
                return true;
            }
            let selected_owner = detached.owner == Some((process, session));
            !(selected_owner
                && (detached.pending.meta.semantics.operations & cancel_operation_mask(flags) != 0
                    || direct_cancel_flag(detached.pending.meta.semantics.direct) & flags != 0
                    || (detached.pending.meta.semantics.lifecycle == lifecycle::FIND_INIT
                        && flags & CKF_FIND_OBJECTS != 0)))
        });
    }

    fn observe_async(&mut self, process: ProcessKey, ev: &Event) {
        if ev.target_function == FUNCTION_NONE {
            self.evidence.async_target_failures =
                self.evidence.async_target_failures.saturating_add(1);
            return;
        }
        if ev.capture & capture::ASYNC_VALUE_UNREADABLE != 0 {
            self.evidence.async_target_failures =
                self.evidence.async_target_failures.saturating_add(1);
            return;
        }
        let Some(meta) = self.slots.get(ev.slot as usize).and_then(Clone::clone) else {
            return;
        };
        let session = meta.session(ev.session);
        match meta.semantics.lifecycle {
            lifecycle::ASYNC_COMPLETE => {
                if ev.rv == CkRv::PENDING.0 {
                    return;
                }
                let key = (process, session, ev.target_function);
                // Exactly-one eligibility: the pending record plus the
                // detached ids this session owns for the function. A
                // completion names only the function, so zero or several
                // eligible records orphan with every record kept — like a
                // tombstoned key, an ambiguous completion cannot prove
                // which operation finished.
                let pending_hit = self.pending.contains_key(&key);
                let mut matches = self.detached.iter().filter_map(|(key, value)| {
                    (value.owner == Some((process, session))
                        && value.pending.meta.function_id == Some(ev.target_function))
                    .then_some(*key)
                });
                let first = matches.next();
                let second = matches.next();
                match (pending_hit, first, second) {
                    (true, None, _) => {
                        let pending = self.pending.remove(&key).expect("eligible pending record");
                        self.complete_pending(process, ev, pending);
                    }
                    (false, Some(detached_key), None) => {
                        // A tombstoned key names two independent
                        // operations; this completion cannot prove which
                        // one finished, so it is refused and the tombstone
                        // stays for the other claimant.
                        if self.detached[&detached_key].collided {
                            self.evidence.async_orphans =
                                self.evidence.async_orphans.saturating_add(1);
                            return;
                        }
                        let pending = self.detached.remove(&detached_key).map(|d| d.pending);
                        let Some(pending) = pending else {
                            self.evidence.async_orphans =
                                self.evidence.async_orphans.saturating_add(1);
                            return;
                        };
                        self.complete_pending(process, ev, pending);
                    }
                    _ => {
                        self.evidence.async_orphans = self.evidence.async_orphans.saturating_add(1);
                    }
                }
            }
            lifecycle::ASYNC_GET_ID if ev.rv == CkRv::OK.0 => {
                let key = (process, session, ev.target_function);
                // The `open` check runs before the removal: a close committed
                // ahead of this GET_ID (no cross-CPU ringbuf order) must not
                // destroy the pending op, whose later completion still applies
                // without `open`.
                let Some(slot) = self.open.get(&(process, session)).map(|info| info.slot) else {
                    self.evidence.async_target_failures =
                        self.evidence.async_target_failures.saturating_add(1);
                    return;
                };
                let Some(pending) = self.pending.remove(&key) else {
                    self.evidence.async_orphans = self.evidence.async_orphans.saturating_add(1);
                    return;
                };
                let detached_key = (
                    session.module,
                    slot,
                    ev.target_function,
                    ev.async_value,
                    process.domain,
                );
                match self.detached.get_mut(&detached_key) {
                    // F-75: a second independent process proves this key names
                    // two operations. The first record stays (neither is
                    // attributable now), the newcomer is dropped, and the key
                    // is tombstoned so later joins and completions refuse
                    // instead of cross-attributing. Still counted as a
                    // duplicate, which keeps the PARTIAL verdict.
                    Some(existing) if existing.process != process => {
                        existing.collided = true;
                        self.evidence.async_duplicates =
                            self.evidence.async_duplicates.saturating_add(1);
                    }
                    // FU-1: a live tombstone survives even a same-owner
                    // re-mint. The newcomer is dropped (its pending was
                    // already consumed above), the original pending and
                    // owner stand, and the duplicate is still counted.
                    // One owner cannot unilaterally rewrite an ambiguous
                    // record while the other owner's claim stands.
                    Some(existing) if existing.collided => {
                        self.evidence.async_duplicates =
                            self.evidence.async_duplicates.saturating_add(1);
                    }
                    Some(existing) => {
                        // Same owner re-minting one id with no live
                        // tombstone: overwrite as before.
                        *existing = Detached {
                            pending,
                            owner: Some((process, session)),
                            process,
                            collided: false,
                        };
                        self.evidence.async_duplicates =
                            self.evidence.async_duplicates.saturating_add(1);
                    }
                    None => {
                        self.detached.insert(
                            detached_key,
                            Detached {
                                pending,
                                owner: Some((process, session)),
                                process,
                                collided: false,
                            },
                        );
                    }
                }
            }
            lifecycle::ASYNC_JOIN if ev.rv == CkRv::OK.0 => {
                let Some(slot) = self.open.get(&(process, session)).map(|info| info.slot) else {
                    self.evidence.async_target_failures =
                        self.evidence.async_target_failures.saturating_add(1);
                    return;
                };
                match self.detached.get_mut(&(
                    session.module,
                    slot,
                    ev.target_function,
                    ev.async_value,
                    process.domain,
                )) {
                    Some(detached) if detached.collided => {
                        // The key names two independent operations and the
                        // module alone knows which one this join means: refuse
                        // without moving custody.
                        self.evidence.async_orphans = self.evidence.async_orphans.saturating_add(1);
                    }
                    Some(detached) => {
                        // A successful join *assigns* the joining
                        // process/session, so custody moves whole: leaving
                        // `process` behind would let the previous holder's
                        // C_Finalize destroy an operation it no longer owns.
                        detached.owner = Some((process, session));
                        detached.process = process;
                    }
                    None => {
                        self.evidence.async_orphans = self.evidence.async_orphans.saturating_add(1)
                    }
                }
            }
            _ => {}
        }
    }

    /// Applies a completion to the in-flight record it named. Shared by the
    /// process-scoped `pending` hit and the detached fallback so the two
    /// lookup paths cannot drift into applying different completion rules.
    fn complete_pending(&mut self, process: ProcessKey, ev: &Event, pending: Pending) {
        let mut completed = pending.event;
        completed.session = ev.session;
        completed.rv = ev.rv;
        completed.ts_ns = ev.ts_ns;
        completed.duration_ns = ev.ts_ns.saturating_sub(pending.started_ns);
        if completed.rv == CkRv::PENDING.0 {
            self.queue_pending(process, &completed, pending.meta);
        } else {
            self.apply_completed(process, &completed, &pending.meta, true);
        }
    }

    fn queue_pending(&mut self, process: ProcessKey, ev: &Event, meta: SlotMeta) {
        let Some(function_id) = meta.function_id else {
            self.evidence.async_target_failures =
                self.evidence.async_target_failures.saturating_add(1);
            return;
        };
        if meta.semantics.lifecycle == lifecycle::OPEN_SESSION && ev.session == SESSION_NONE {
            self.evidence.async_target_failures =
                self.evidence.async_target_failures.saturating_add(1);
            return;
        }
        self.sequence = self.sequence.wrapping_add(1);
        let key = (process, meta.session(ev.session), function_id);
        let pending = Pending {
            event: *ev,
            meta,
            started_ns: ev.ts_ns.saturating_sub(ev.duration_ns),
            sequence: self.sequence,
        };
        if self.pending.insert(key, pending).is_some() {
            self.evidence.async_duplicates = self.evidence.async_duplicates.saturating_add(1);
        }
        self.evict_pending_if_needed();
    }

    fn evict_pending_if_needed(&mut self) {
        // `pending`/`detached` never drew from the state budget
        // (`MAX_PENDING` bounds them instead), so this eviction returns
        // no keys.
        if self.pending.len() + self.detached.len() <= MAX_PENDING {
            return;
        }
        let pending = self
            .pending
            .iter()
            .min_by_key(|(_, value)| value.sequence)
            .map(|(k, _)| *k);
        let detached = self
            .detached
            .iter()
            .min_by_key(|(_, value)| value.pending.sequence)
            .map(|(k, value)| (*k, value.pending.sequence));
        match (pending, detached) {
            (Some(key), Some((detached_key, detached_sequence))) => {
                if self.pending[&key].sequence <= detached_sequence {
                    self.pending.remove(&key);
                } else {
                    self.detached.remove(&detached_key);
                }
            }
            (Some(key), None) => {
                self.pending.remove(&key);
            }
            (None, Some((key, _))) => {
                self.detached.remove(&key);
            }
            (None, None) => return,
        }
        self.evidence.async_evictions = self.evidence.async_evictions.saturating_add(1);
    }

    fn observe_templates(&mut self, ev: &Event, meta: &SlotMeta) {
        if !self.policy.uses_unsafe_decoders() {
            return;
        }
        if meta.semantics.template0_arg != p11scope_ebpf_common::ARG_NONE {
            self.record_template(
                ev.slot,
                0,
                if meta.semantics.template1_arg != p11scope_ebpf_common::ARG_NONE {
                    Some("public")
                } else {
                    None
                },
                meta,
                &ev.attr_types,
                ev.attr_count,
                ev.attr_total,
                ev.attr_bools,
                ev.attr_bools_seen,
            );
        }
        if meta.semantics.template1_arg != p11scope_ebpf_common::ARG_NONE {
            self.record_template(
                ev.slot,
                1,
                Some("private"),
                meta,
                &ev.attr_types1,
                ev.attr_count1,
                ev.attr_total1,
                ev.attr_bools1,
                ev.attr_bools_seen1,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_template(
        &mut self,
        slot: u32,
        index: u8,
        role: Option<&'static str>,
        meta: &SlotMeta,
        types: &[u64; p11scope_ebpf_common::MAX_ATTRS],
        count: u32,
        total: u32,
        bools: u32,
        bools_seen: u32,
    ) {
        let key = (slot, index);
        if !self.templates.contains_key(&key) {
            if !self.admit(1) {
                return;
            }
            self.templates.insert(
                key,
                TemplateStat {
                    names: meta.names.clone(),
                    aliased: meta.aliased,
                    role,
                    ..Default::default()
                },
            );
        }
        let missing: BTreeSet<u64> = types[..(count as usize).min(types.len())]
            .iter()
            .copied()
            .filter(|attr_type| !self.templates[&key].attr_types.contains(attr_type))
            .collect();
        let add_types = missing.is_empty() || self.admit(missing.len());
        let stat = self.templates.get_mut(&key).unwrap();
        if add_types {
            stat.attr_types.extend(missing);
        }
        stat.bools_true |= bools & bools_seen;
        stat.bools_false |= bools_seen & !bools;
        stat.truncated |= total > count;
    }

    fn record_cgroup_mechanism(
        &mut self,
        cgroup_id: u64,
        mechanism: u64,
        rv: u64,
        unregistered: bool,
        from_standard_layout: bool,
        from_confirmed: bool,
    ) {
        let Some(cgroup) = self.cgroups.get(&cgroup_id) else {
            return;
        };
        let exists = cgroup.mechanisms.contains_key(&mechanism);
        if !exists && !self.admit(1) {
            return;
        }
        let stat = self
            .cgroups
            .get_mut(&cgroup_id)
            .unwrap()
            .mechanisms
            .entry(mechanism)
            .or_default();
        stat.unregistered |= unregistered;
        stat.attributed_standard_layout |= from_standard_layout;
        stat.attributed_confirmed |= from_confirmed;
        stat.calls += 1;
        if rv != CkRv::OK.0 && rv != CkRv::PENDING.0 {
            stat.errors += 1;
        }
    }

    /// Attribute one mechanism observation to its event's sole-owner
    /// module, inside the capture-wide row. Slots with no sole owner
    /// (`MODULE_UNRESOLVED`) count in the row but in no cell — a guess
    /// at a provider is never recorded. Each new cell takes one key
    /// from the shared state budget; a refused cell records nothing
    /// and counts the usual disclosed drop. The error rule mirrors
    /// [`record_call`] (any nonzero `rv`), which is observably the
    /// cgroup recorder's nonzero non-PENDING rule: PENDING diverts to
    /// the async queue upstream, so it never reaches any recorder and
    /// the cells partition the row exactly.
    fn record_module_mechanism(
        &mut self,
        mechanism: u64,
        module: ModuleId,
        rv: u64,
        unregistered: bool,
        from_standard_layout: bool,
        from_confirmed: bool,
    ) {
        if module == MODULE_UNRESOLVED {
            return;
        }
        // The capture-wide row always exists at our call sites; without
        // a rendered row there is no breakdown to record into.
        let is_new = match self.mechanisms.get(&mechanism) {
            None => return,
            Some(stat) => !stat.by_module.contains_key(&module),
        };
        if is_new && !self.admit(1) {
            return;
        }
        if let Some(stat) = self.mechanisms.get_mut(&mechanism) {
            let cell = stat.by_module.entry(module).or_default();
            cell.unregistered |= unregistered;
            cell.attributed_standard_layout |= from_standard_layout;
            cell.attributed_confirmed |= from_confirmed;
            cell.calls += 1;
            if rv != 0 {
                cell.errors += 1;
            }
        }
    }

    fn clear_operations(&mut self, process: ProcessKey, session: SessionRef, mask: u16) -> bool {
        let before = self.active_ops.len();
        self.active_ops.retain(|(owner, handle, operation), _| {
            !(*owner == process && *handle == session && mask & *operation != 0)
        });
        let freed = before - self.active_ops.len();
        self.release_keys(freed);
        freed != 0
    }

    fn clear_session_state(&mut self, process: ProcessKey, session: SessionRef) -> bool {
        let mut changed = self.clear_operations(process, session, u16::MAX);
        if self.find_active.remove(&(process, session)) {
            self.release_keys(1);
            changed = true;
        }
        if self.inherited_ambiguous.remove(&(process, session)) {
            self.release_keys(1);
            changed = true;
        }
        let pending_before = self.pending.len();
        self.pending
            .retain(|(owner, handle, _), _| !(*owner == process && *handle == session));
        changed |= self.pending.len() != pending_before;
        for detached in self.detached.values_mut() {
            if detached.owner == Some((process, session)) {
                detached.owner = None;
                changed = true;
            }
        }
        changed
    }

    fn retire_session(&mut self, process: ProcessKey, session: SessionRef) -> bool {
        let existed = self.open.remove(&(process, session)).is_some();
        if existed {
            self.release_keys(1);
        }
        self.clear_session_state(process, session);
        if existed {
            self.sessions.closed = self.sessions.closed.saturating_add(1);
        }
        existed
    }

    pub fn retire_process(&mut self, process: ProcessKey) -> u64 {
        self.retire_scope(process, None)
    }

    /// Retires whole processes in one pass per map: the exit path's
    /// batch form of [`Self::retire_process`]. The session loop removes
    /// open sessions (each counts closed and leaves a retired tombstone
    /// keeping its pseudonym for late calls and closes); one retain
    /// pass per remaining map then sweeps every listed process's rows —
    /// the per-session clears would only revisit rows these passes
    /// already remove, so the loop skips them. Each process's
    /// `reduced_histories` entry is removed with the key refunded only
    /// on actual removal — so an exit retire plus a history retire of
    /// the same key refunds once. Returns how many input processes lost
    /// any swept entry.
    pub fn retire_processes(&mut self, processes: &BTreeSet<ProcessKey>) -> u64 {
        self.retire_processes_inner(processes, true)
    }

    /// Batch retire for exec bumps: identical to [`Self::retire_processes`]
    /// except no tombstones are kept — the retired key carries the old
    /// exec id, so they could never match a late close and would only
    /// spend the cap. The swept pending/detached rows still feed the end
    /// gap, exactly as for exits.
    pub fn retire_processes_for_exec(&mut self, processes: &BTreeSet<ProcessKey>) -> u64 {
        self.retire_processes_inner(processes, false)
    }

    fn retire_processes_inner(
        &mut self,
        processes: &BTreeSet<ProcessKey>,
        tombstones: bool,
    ) -> u64 {
        if processes.is_empty() {
            return 0;
        }
        // Gap baselines ahead of every sweep, so the retired gap count
        // below cannot miss rows any pass removes.
        let pending_before = self.pending.len();
        let detached_before = self.detached.len();
        let mut touched = BTreeSet::new();
        // Open sessions first: each removed session returns its key and
        // counts closed. Collected first because the loop mutates the map.
        let sessions: Vec<(ProcessKey, SessionRef)> = self
            .open
            .keys()
            .filter(|(owner, _)| processes.contains(owner))
            .map(|(owner, session)| (*owner, *session))
            .collect();
        for (process, session) in &sessions {
            let info = self.open.remove(&(*process, *session));
            if let Some(info) = info {
                self.release_keys(1);
                touched.insert(*process);
                // A counted close leaves a tombstone keeping its
                // pseudonym for late calls and closes (live threads can
                // outlive the leader exit); past the cap the lowest
                // entry evicts with its counted eviction. Exec bumps
                // skip this: their keys carry the old exec id and could
                // never match.
                if tombstones {
                    self.retired_sessions
                        .insert((*process, *session), info.pseudonym);
                    if self.retired_sessions.len() > MAX_RETIRED_SESSIONS {
                        self.retired_sessions.pop_first();
                        self.retired_session_evictions =
                            self.retired_session_evictions.saturating_add(1);
                    }
                }
            }
            // No per-session clear: the retain passes below sweep the
            // same rows by owner in one pass each (a detached record's
            // owner names its own process, so owner-clears are subsumed
            // by the process-keyed removal too).
            if info.is_some() {
                self.sessions.closed = self.sessions.closed.saturating_add(1);
            }
        }
        // One retain pass per remaining map, in `clear_scope` order:
        // the session loop above already cleared per-session state,
        // so each delta refunds only what its own pass removed.
        let ops_before = self.active_ops.len();
        self.active_ops.retain(|(owner, _, _), _| {
            let drop = processes.contains(owner);
            if drop {
                touched.insert(*owner);
            }
            !drop
        });
        self.release_keys(ops_before - self.active_ops.len());
        let find_before = self.find_active.len();
        self.find_active.retain(|(owner, _)| {
            let drop = processes.contains(owner);
            if drop {
                touched.insert(*owner);
            }
            !drop
        });
        self.release_keys(find_before - self.find_active.len());
        let ambiguous_before = self.inherited_ambiguous.len();
        self.inherited_ambiguous.retain(|(owner, _)| {
            let drop = processes.contains(owner);
            if drop {
                touched.insert(*owner);
            }
            !drop
        });
        self.release_keys(ambiguous_before - self.inherited_ambiguous.len());
        // `pending` and `detached` never drew from the budget, so their
        // sweep below returns nothing — same as `clear_scope`. The swept
        // rows were still unresolved, so they move into the retired gap
        // count instead of vanishing from `pending_at_end`.
        self.pending.retain(|(owner, _, _), _| {
            let drop = processes.contains(owner);
            if drop {
                touched.insert(*owner);
            }
            !drop
        });
        self.detached.retain(|_, detached| {
            let drop = processes.contains(&detached.process);
            if drop {
                touched.insert(detached.process);
            }
            !drop
        });
        self.exit_retired_pending = self.exit_retired_pending.saturating_add(
            (pending_before - self.pending.len() + detached_before - self.detached.len()) as u64,
        );
        for process in processes {
            if self.next_pseudonym.remove(process).is_some() {
                self.release_keys(1);
                touched.insert(*process);
            }
            // R10: the exit path frees the process entry; the refund
            // lands only on actual removal, so an exit retire plus a
            // history retire of the same key refunds exactly once.
            if self.reduced_histories.remove(process) {
                self.release_keys(1);
                touched.insert(*process);
            }
        }
        touched.len() as u64
    }

    /// Drops session-scoped state for `process`. `None` retires the whole
    /// process — every module's state, plus the process-scoped bookkeeping —
    /// which is what a process exit or a pid reuse means. `Some(id)` retires
    /// one module's Cryptoki (`C_Finalize`, or a call answering
    /// `CKR_CRYPTOKI_NOT_INITIALIZED`) and leaves every other module in that
    /// same process untouched.
    ///
    /// Returns whether *this scope* held any state before the sweep, so a
    /// module-scoped call cannot report a reconciliation on the strength of
    /// another module's live state.
    fn clear_scope(
        &mut self,
        process: ProcessKey,
        module: Option<ModuleId>,
        count_closed: bool,
    ) -> u64 {
        let had_state = self.has_scope_state(process, module);
        let owned = scoped(process, module);
        let sessions: Vec<SessionRef> = self
            .open
            .keys()
            .filter(|(owner, session)| owned(owner, session))
            .map(|(_, session)| *session)
            .collect();
        for session in &sessions {
            let existed = self.open.remove(&(process, *session)).is_some();
            if existed {
                self.release_keys(1);
            }
            self.clear_session_state(process, *session);
            if existed && count_closed {
                self.sessions.closed = self.sessions.closed.saturating_add(1);
            }
        }
        // Sessions the capture never saw opening leave state behind that no
        // `retire_session` above could have reached.
        let ops_before = self.active_ops.len();
        self.active_ops
            .retain(|(owner, session, _), _| !owned(owner, session));
        self.release_keys(ops_before - self.active_ops.len());
        let find_before = self.find_active.len();
        self.find_active
            .retain(|(owner, session)| !owned(owner, session));
        self.release_keys(find_before - self.find_active.len());
        let ambiguous_before = self.inherited_ambiguous.len();
        self.inherited_ambiguous
            .retain(|(owner, session)| !owned(owner, session));
        self.release_keys(ambiguous_before - self.inherited_ambiguous.len());
        // `pending` and `detached` never drew from the budget
        // (`MAX_PENDING` bounds them instead), so their sweep below
        // returns nothing.
        self.pending
            .retain(|(owner, session, _), _| !owned(owner, session));
        // Async ids die with the Cryptoki that issued them, adopted or
        // floating: a later C_Initialize in this process could mint an
        // identical (module, slot, function, value) key, and C_AsyncJoin would
        // adopt a dead operation. Scoped by the record's own process, so
        // another process's ids for the same module are untouched.
        let owned_id = scoped_detached(process, module);
        self.detached
            .retain(|(id, ..), detached| !owned_id(id, detached));
        if module.is_none() {
            // Pseudonym numbering is per process and must not restart while
            // another module's sessions are still live under it.
            if self.next_pseudonym.remove(&process).is_some() {
                self.release_keys(1);
            }
        }
        u64::from(had_state)
    }

    fn retire_scope(&mut self, process: ProcessKey, module: Option<ModuleId>) -> u64 {
        self.clear_scope(process, module, true)
    }

    /// Inherits the parent's sessions into the fork child. Returns
    /// whether the child's pseudonym counter moved (any session
    /// inherited): the caller stashes it on the never-freed history
    /// task, as for [`Self::observe_process`].
    pub fn fork_process(&mut self, parent: ProcessKey, child: ProcessKey) -> bool {
        if parent.domain != child.domain || !self.accepts_domain(parent.domain) {
            return false;
        }
        // A birth FORK is one-shot and precedes every child's own CALL.
        if self.reduced_histories.contains(&child) || !self.admit(1) {
            return false;
        }
        #[cfg(test)]
        self.fork_op_visits.set(0);
        self.reduced_histories.insert(child);
        // Inherits every module's sessions; each carries its own module along.
        let sessions: Vec<(SessionRef, SessionInfo)> = self
            .open
            .iter()
            .filter(|((owner, _), _)| *owner == parent)
            .map(|((_, session), info)| (*session, *info))
            .collect();
        // The parent's in-flight ops, grouped once by session (ordered
        // keys, so per-session op order matches the map order): each fork
        // visits every parent op once during grouping plus once during its
        // own session's inheritance — O(sessions + ops), not the
        // O(sessions x ops) scan-per-session below used to pay.
        let mut grouped: BTreeMap<SessionRef, Vec<(u16, Binding)>> = BTreeMap::new();
        for ((owner, handle, operation), binding) in self.active_ops.iter() {
            if *owner == parent {
                grouped
                    .entry(*handle)
                    .or_default()
                    .push((*operation, *binding));
            }
        }
        let mut inherited_any = false;
        for (session, info) in sessions {
            if !info.fork_safe {
                let key = (child, session);
                if self.inherited_ambiguous.contains(&key) || self.admit(1) {
                    self.inherited_ambiguous.insert(key);
                }
                continue;
            }
            let open_key = (child, session);
            let needed = usize::from(!self.next_pseudonym.contains_key(&child))
                + usize::from(!self.open.contains_key(&open_key));
            if !self.admit(needed) {
                continue;
            }
            let counter = self.next_pseudonym.entry(child).or_default();
            *counter += 1;
            inherited_any = true;
            self.open.insert(
                open_key,
                SessionInfo {
                    pseudonym: *counter,
                    ..info
                },
            );
            self.sessions.inherited = self.sessions.inherited.saturating_add(1);
            if let Some(ops) = grouped.get(&session) {
                for (operation, binding) in ops {
                    #[cfg(test)]
                    self.fork_op_visits.set(self.fork_op_visits.get() + 1);
                    if binding.fork_safe {
                        let key = (child, session, *operation);
                        if self.active_ops.contains_key(&key) || self.admit(1) {
                            self.active_ops.insert(key, *binding);
                        }
                    } else {
                        let key = (child, session);
                        if self.inherited_ambiguous.contains(&key) || self.admit(1) {
                            self.inherited_ambiguous.insert(key);
                        }
                    }
                }
            }
            if self.find_active.contains(&(parent, session)) {
                let key = (child, session);
                if self.find_active.contains(&key) || self.admit(1) {
                    self.find_active.insert(key);
                }
            }
        }
        self.update_peak();
        inherited_any
    }

    /// The process's live pseudonym counter, if it opened or inherited
    /// any session since its last retire. Read by the caller right after
    /// [`Self::observe_process`] or [`Self::fork_process`] reports an
    /// increment, for the history-task stash.
    pub(crate) fn next_pseudonym_value(&self, process: ProcessKey) -> Option<u64> {
        self.next_pseudonym.get(&process).copied()
    }

    /// Reseeds a reopened generation's counter from the history
    /// task's sticky copy. Seeds only when absent, so a live counter is
    /// never overwritten; budget-gated like every insert, so a spent
    /// budget degrades to relabeling (counted by `admit`). Never called
    /// for exec bumps: the new image restarts numbering at #1.
    pub(crate) fn seed_next_pseudonym(&mut self, process: ProcessKey, counter: u64) {
        if !self.next_pseudonym.contains_key(&process) && self.admit(1) {
            self.next_pseudonym.insert(process, counter);
        }
    }

    /// Retired tombstones evicted past the cap, for the A0 sampler.
    pub(crate) fn retired_session_evictions(&self) -> u64 {
        self.retired_session_evictions
    }

    fn update_peak(&mut self) {
        self.sessions.peak_concurrent = self.sessions.peak_concurrent.max(self.open.len() as u64);
    }

    /// Pseudonym for the raw handle `raw` as issued by the module attached at
    /// `slot`. Two modules in one process may both issue handle 5; each keeps
    /// its own pseudonym, drawn from one per-process sequence so the rendered
    /// numbers stay distinct.
    pub fn session_pseudonym(&self, pid: u32, slot: u32, raw: u64) -> Option<u64> {
        let process = ProcessKey::from_pid(pid);
        self.session_pseudonym_process(process, slot, raw)
    }

    pub fn session_pseudonym_process(
        &self,
        process: ProcessKey,
        slot: u32,
        raw: u64,
    ) -> Option<u64> {
        self.session_pseudonym_inner(process, slot, raw, true)
    }

    /// Live-only pseudonym: like [`Self::session_pseudonym_process`]
    /// but without the exit-retired tombstone fallback. An open event
    /// never operates on an existing session — a reopened handle is a
    /// new session — so its trace line must never print a retired
    /// label.
    pub fn live_session_pseudonym_process(
        &self,
        process: ProcessKey,
        slot: u32,
        raw: u64,
    ) -> Option<u64> {
        self.session_pseudonym_inner(process, slot, raw, false)
    }

    fn session_pseudonym_inner(
        &self,
        process: ProcessKey,
        slot: u32,
        raw: u64,
        include_retired: bool,
    ) -> Option<u64> {
        let module = self
            .slots
            .get(slot as usize)
            .and_then(Option::as_ref)
            .map_or(MODULE_UNRESOLVED, |meta| meta.module);
        let key = (
            process,
            SessionRef {
                module,
                handle: raw,
            },
        );
        let live = self.open.get(&key).map(|info| info.pseudonym);
        if !include_retired {
            return live;
        }
        live
            // Exit-retired sessions keep their label in the tombstone,
            // so surviving threads' late calls still print `sess#N`.
            .or_else(|| self.retired_sessions.get(&key).copied())
    }

    pub fn mechanisms(&self) -> &BTreeMap<u64, MechStat> {
        &self.mechanisms
    }
    pub fn templates(&self) -> &BTreeMap<(u32, u8), TemplateStat> {
        &self.templates
    }
    pub fn sessions(&self) -> SessionStats {
        self.sessions
    }
    pub fn logins(&self) -> &BTreeMap<u32, u64> {
        &self.logins
    }
    pub fn cgroups(&self) -> &BTreeMap<u64, CgroupStat> {
        &self.cgroups
    }
    pub fn orphan_ops(&self) -> u64 {
        self.orphan_ops
    }
    pub fn unmatched_closes(&self) -> u64 {
        self.unmatched_closes
    }
    pub fn semantic_evidence(&self) -> SemanticEvidence {
        self.evidence
    }
    /// A0 lens (R7/R8/R10/R12). Read-only: lens plus the two tail
    /// totals (O(rows), emit path only, never on the hot path).
    pub(crate) fn memory_lens(&self) -> crate::memory_counters::StateLens {
        use crate::memory_counters::{
            HEAP_MAP_ENTRY, HEAP_MECH_ROW, HEAP_TEMPLATE_ROW, StateLens, counter_row,
        };
        use std::mem::size_of;
        let param_combos: usize = self.mechanisms.values().map(|m| m.param_combos.len()).sum();
        let attr_types: usize = self.templates.values().map(|t| t.attr_types.len()).sum();
        let by_module: usize = self.mechanisms.values().map(|m| m.by_module.len()).sum();
        let cgroup_mechanisms: usize = self.cgroups.values().map(|c| c.mechanisms.len()).sum();
        StateLens {
            param_combos: counter_row(
                param_combos,
                size_of::<((u32, u64, u64, u64), u64)>(),
                HEAP_MAP_ENTRY,
            ),
            attr_types: counter_row(attr_types, size_of::<u64>(), HEAP_MAP_ENTRY),
            by_module: counter_row(
                by_module,
                size_of::<(ModuleId, MechCallStat)>(),
                HEAP_MAP_ENTRY,
            ),
            cgroup_mechanisms: counter_row(
                cgroup_mechanisms,
                size_of::<(u64, MechCallStat)>(),
                HEAP_MAP_ENTRY,
            ),
            cgroup_retained_paths: counter_row(
                self.cgroup_retained_paths.len(),
                size_of::<(u64, String)>(),
                HEAP_MAP_ENTRY,
            ),
            mechanisms: counter_row(
                self.mechanisms.len(),
                size_of::<(u64, MechStat)>(),
                HEAP_MECH_ROW,
            ),
            templates: counter_row(
                self.templates.len(),
                size_of::<((u32, u8), TemplateStat)>(),
                HEAP_TEMPLATE_ROW,
            ),
            logins: counter_row(self.logins.len(), size_of::<(u32, u64)>(), HEAP_MAP_ENTRY),
            cgroups: counter_row(
                self.cgroups.len(),
                size_of::<(u64, CgroupStat)>(),
                HEAP_MAP_ENTRY,
            ),
            mech_shapes: counter_row(
                self.mech_shapes.len(),
                size_of::<(u64, u32)>(),
                HEAP_MAP_ENTRY,
            ),
            reduced: counter_row(
                self.reduced_histories.len(),
                size_of::<ProcessKey>(),
                HEAP_MAP_ENTRY,
            ),
            open: counter_row(
                self.open.len(),
                size_of::<((ProcessKey, SessionRef), SessionInfo)>(),
                HEAP_MAP_ENTRY,
            ),
            active_ops: counter_row(
                self.active_ops.len(),
                size_of::<((ProcessKey, SessionRef, u16), Binding)>(),
                HEAP_MAP_ENTRY,
            ),
            next_pseudonym: counter_row(
                self.next_pseudonym.len(),
                size_of::<(ProcessKey, u64)>(),
                HEAP_MAP_ENTRY,
            ),
            find_active: counter_row(
                self.find_active.len(),
                size_of::<(ProcessKey, SessionRef)>(),
                HEAP_MAP_ENTRY,
            ),
            pending: counter_row(
                self.pending.len(),
                size_of::<((ProcessKey, SessionRef, u32), Pending)>(),
                HEAP_MAP_ENTRY,
            ),
            detached: counter_row(
                self.detached.len(),
                size_of::<((ModuleId, u64, u32, u64, u64), Detached)>(),
                HEAP_MAP_ENTRY,
            ),
            inherited_ambiguous: counter_row(
                self.inherited_ambiguous.len(),
                size_of::<(ProcessKey, SessionRef)>(),
                HEAP_MAP_ENTRY,
            ),
            retired_sessions: counter_row(
                self.retired_sessions.len(),
                size_of::<((ProcessKey, SessionRef), u64)>(),
                HEAP_MAP_ENTRY,
            ),
        }
    }
    /// A0 sample: distinct processes owning R12 rows, for the 60 s
    /// live/dead split. O(entries): called only on the emit path,
    /// never on the hot path. Covers `detached` too: its map key is
    /// module-scoped, so only the record's own `process` names the
    /// owning process (a process whose only rows are detached would
    /// otherwise be counted in neither live nor dead). Test-only since
    /// round 4: production uses `memory_process_pids` (u32 directly)
    /// via `memory_sample`.
    #[cfg(test)]
    pub(crate) fn memory_process_keys(&self) -> Vec<ProcessKey> {
        let mut keys = BTreeSet::new();
        keys.extend(self.reduced_histories.iter().copied());
        keys.extend(self.open.keys().map(|(process, _)| *process));
        keys.extend(self.active_ops.keys().map(|(process, _, _)| *process));
        keys.extend(self.next_pseudonym.keys().copied());
        keys.extend(self.find_active.iter().map(|(process, _)| *process));
        keys.extend(self.pending.keys().map(|(process, _, _)| *process));
        keys.extend(self.detached.values().map(|detached| detached.process));
        keys.extend(self.inherited_ambiguous.iter().map(|(process, _)| *process));
        keys.into_iter().collect()
    }
    /// A0 sample pids: distinct owner pids across R10 + R12, collected
    /// straight into a `BTreeSet<u32>` with no intermediate
    /// `Vec<ProcessKey>` (Important 3). O(entries), emit path only.
    pub(crate) fn memory_process_pids(&self) -> BTreeSet<u32> {
        let mut pids = BTreeSet::new();
        pids.extend(self.reduced_histories.iter().map(|key| key.pid));
        pids.extend(self.open.keys().map(|(process, _)| process.pid));
        pids.extend(self.active_ops.keys().map(|(process, _, _)| process.pid));
        pids.extend(self.next_pseudonym.keys().map(|key| key.pid));
        pids.extend(self.find_active.iter().map(|(process, _)| process.pid));
        pids.extend(self.pending.keys().map(|(process, _, _)| process.pid));
        pids.extend(self.detached.values().map(|detached| detached.process.pid));
        pids.extend(
            self.inherited_ambiguous
                .iter()
                .map(|(process, _)| process.pid),
        );
        pids
    }
    /// A0 one-pass sample (Blocker 2 + Important 3): one live-pid set
    /// per 60 s pass, then dead-owned ROW counts + bytes per R10/R12
    /// map from that same set, plus the live/dead process counts over
    /// R10+R12 owners. Returns `(live, dead, dead_rows, sample_us)`.
    /// O(entries) + O(distinct pids) probes, emit path only. PID reuse
    /// undercounts dead (a recycled pid reads live); B1 replaces this
    /// with an incremental split and keeps it as the cross-check.
    pub(crate) fn memory_sample(
        &self,
        probe: &dyn Fn(u32) -> bool,
    ) -> (u64, u64, crate::memory_counters::StateDeadLens, u64) {
        use crate::memory_counters::{HEAP_MAP_ENTRY, StateDeadLens, counter_row};
        use std::mem::size_of;
        let start = std::time::Instant::now();
        let pids = self.memory_process_pids();
        let live_pids: BTreeSet<u32> = pids.iter().copied().filter(|pid| probe(*pid)).collect();
        let live = live_pids.len() as u64;
        let dead_processes = (pids.len() as u64).saturating_sub(live);
        let is_dead = |pid: u32| !live_pids.contains(&pid);
        let reduced_dead = self
            .reduced_histories
            .iter()
            .filter(|key| is_dead(key.pid))
            .count();
        let open_dead = self
            .open
            .keys()
            .filter(|(process, _)| is_dead(process.pid))
            .count();
        let active_ops_dead = self
            .active_ops
            .keys()
            .filter(|(process, _, _)| is_dead(process.pid))
            .count();
        let next_pseudonym_dead = self
            .next_pseudonym
            .keys()
            .filter(|key| is_dead(key.pid))
            .count();
        let find_active_dead = self
            .find_active
            .iter()
            .filter(|(process, _)| is_dead(process.pid))
            .count();
        let pending_dead = self
            .pending
            .keys()
            .filter(|(process, _, _)| is_dead(process.pid))
            .count();
        let detached_dead = self
            .detached
            .values()
            .filter(|detached| is_dead(detached.process.pid))
            .count();
        let inherited_ambiguous_dead = self
            .inherited_ambiguous
            .iter()
            .filter(|(process, _)| is_dead(process.pid))
            .count();
        // Tombstones are not owners (`memory_process_pids` excludes
        // them), so a live process's entries split by its own liveness
        // through the other maps' pids, exactly as its rows do.
        let retired_sessions_dead = self
            .retired_sessions
            .iter()
            .filter(|((process, _), _)| is_dead(process.pid))
            .count();
        let sample_us = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        let dead = StateDeadLens {
            reduced_dead: counter_row(reduced_dead, size_of::<ProcessKey>(), HEAP_MAP_ENTRY),
            open_dead: counter_row(
                open_dead,
                size_of::<((ProcessKey, SessionRef), SessionInfo)>(),
                HEAP_MAP_ENTRY,
            ),
            active_ops_dead: counter_row(
                active_ops_dead,
                size_of::<((ProcessKey, SessionRef, u16), Binding)>(),
                HEAP_MAP_ENTRY,
            ),
            next_pseudonym_dead: counter_row(
                next_pseudonym_dead,
                size_of::<(ProcessKey, u64)>(),
                HEAP_MAP_ENTRY,
            ),
            find_active_dead: counter_row(
                find_active_dead,
                size_of::<(ProcessKey, SessionRef)>(),
                HEAP_MAP_ENTRY,
            ),
            pending_dead: counter_row(
                pending_dead,
                size_of::<((ProcessKey, SessionRef, u32), Pending)>(),
                HEAP_MAP_ENTRY,
            ),
            detached_dead: counter_row(
                detached_dead,
                size_of::<((ModuleId, u64, u32, u64, u64), Detached)>(),
                HEAP_MAP_ENTRY,
            ),
            inherited_ambiguous_dead: counter_row(
                inherited_ambiguous_dead,
                size_of::<(ProcessKey, SessionRef)>(),
                HEAP_MAP_ENTRY,
            ),
            retired_sessions_dead: counter_row(
                retired_sessions_dead,
                size_of::<((ProcessKey, SessionRef), u64)>(),
                HEAP_MAP_ENTRY,
            ),
        };
        (live, dead_processes, dead, sample_us)
    }
    pub fn pending_at_end(&self) -> u64 {
        ((self.pending.len() + self.detached.len()) as u64)
            .saturating_add(self.exit_retired_pending)
    }
    /// E20 test-only visit count from the last `fork_process`.
    #[cfg(test)]
    pub(crate) fn fork_op_visits(&self) -> u64 {
        self.fork_op_visits.get()
    }
    pub fn has_process_state(&self, process: ProcessKey) -> bool {
        self.has_scope_state(process, None)
    }

    /// Whether `process` still holds session-scoped state. `Some(id)` asks
    /// about one module's state only. Shares both `scoped` (session-keyed
    /// maps) and `scoped_detached` (the module-keyed async ids) with
    /// `retire_scope`, so the question and the sweep that answers it cannot
    /// disagree.
    fn has_scope_state(&self, process: ProcessKey, module: Option<ModuleId>) -> bool {
        let owned = scoped(process, module);
        let owned_id = scoped_detached(process, module);
        self.open
            .keys()
            .any(|(owner, session)| owned(owner, session))
            || self
                .active_ops
                .keys()
                .any(|(owner, session, _)| owned(owner, session))
            || self
                .find_active
                .iter()
                .any(|(owner, session)| owned(owner, session))
            || self
                .pending
                .keys()
                .any(|(owner, session, _)| owned(owner, session))
            // A floating async id is live state — it is still joinable — and
            // now attributable, so it counts.
            || self
                .detached
                .iter()
                .any(|((id, ..), record)| owned_id(id, record))
            || self
                .inherited_ambiguous
                .iter()
                .any(|(owner, session)| owned(owner, session))
    }
    pub fn pid_has_process_state(&self, pid: u32) -> bool {
        self.reduced_histories
            .iter()
            .any(|process| process.pid == pid && self.has_process_state(*process))
    }
    pub fn templates_truncated(&self) -> bool {
        self.templates.values().any(|t| t.truncated)
    }
    pub fn mech_shapes(&self) -> &BTreeMap<u64, u32> {
        &self.mech_shapes
    }

    pub fn shape_decode_failures(&self) -> u64 {
        if !self.policy.uses_unsafe_decoders() {
            return 0;
        }
        self.mechanisms
            .iter()
            .filter(|(id, stat)| !stat.param_combos.is_empty() || self.mech_shapes.contains_key(id))
            .map(|(_, stat)| stat.init_no_shape)
            .sum()
    }

    pub fn total_shape_decode_failures(&self) -> u64 {
        if !self.policy.uses_unsafe_decoders() {
            return 0;
        }
        self.mechanisms
            .iter()
            .filter(|(id, stat)| stat.param_combos.is_empty() && self.mech_shapes.contains_key(id))
            .count() as u64
    }
}

fn record_call(stat: &mut MechStat, ev: &Event) {
    stat.calls += 1;
    if ev.rv != 0 {
        stat.errors += 1;
    }
    stat.buckets[bucket_of(ev.duration_ns) as usize] += 1;
    stat.total_ns = stat.total_ns.saturating_add(ev.duration_ns);
    stat.max_ns = stat.max_ns.max(ev.duration_ns);
}

#[cfg(test)]
mod tests;
