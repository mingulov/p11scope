//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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

mod async_ops;
mod earlier_run;
mod observe;
mod operations;
mod queries;
mod recording;
mod retirement;
mod setup;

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
    /// In nanoseconds: an older call with this number means an earlier session.
    opened: crate::library_run::Opened,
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
    !crate::mechanism_names::hidden_by_layout(standard_layout_only, mechanism)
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
    /// The plan `slots` were read from; `None` when it cannot be told.
    followed: Option<crate::plan::PlanFence>,
    reduced_histories: BTreeSet<ProcessKey>,
    next_pseudonym: BTreeMap<ProcessKey, u64>,
    open: BTreeMap<(ProcessKey, SessionRef), SessionInfo>,
    active_ops: BTreeMap<(ProcessKey, SessionRef, u16), Binding>,
    find_active: BTreeSet<(ProcessKey, SessionRef)>,
    inherited_ambiguous: BTreeSet<(ProcessKey, SessionRef)>,
    /// Each library a process started or ended: tells its calls of this run
    /// from those of a run before.
    runs: BTreeMap<(ProcessKey, ModuleId), crate::library_run::LibraryRun>,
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
