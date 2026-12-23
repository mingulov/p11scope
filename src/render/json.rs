//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render.rs

use super::*;
mod evidence;
pub(crate) use evidence::versioned_evidence;

mod cgroups;
mod profile_parts;
mod sections;
pub(crate) use cgroups::cgroup_verbose_section;
pub(in crate::render) use cgroups::{SessionsOut, cgroups_out, templates_out};
#[cfg(test)]
pub(in crate::render) use cgroups::{
    cgroup_verbose_section_with_live_root, cgroups_out_with_live_root,
};
pub(crate) use profile_parts::evidence_envelope;
pub(in crate::render) use profile_parts::{
    profile_logins_out, profile_mechanisms_out, profile_sessions_out, profile_templates_value,
};
#[cfg(test)]
pub(in crate::render) use sections::{
    METRICS_KEYS_SORTED, MetricsKey, PROFILE_KEYS_SORTED, ProfileKey, metrics_section_value,
    profile_section_value,
};
pub(crate) use sections::{StreamedMetricsReport, StreamedProfileReport};

/// A found `schema` value for a refusal: control-escaped and
/// length-bounded, so a hostile 16 KiB string cannot flood stderr.
/// Genuine schema ids are short and render in full. One escaping
/// pass: [`escape_controls`] must not run first, or the `{:?}`
/// quoting below would escape its backslashes a second time.
pub(crate) fn render_found_schema(schema: &str) -> String {
    const MAX_SCHEMA_HINT_CHARS: usize = 120;
    let truncated: String = schema.chars().take(MAX_SCHEMA_HINT_CHARS).collect();
    if truncated.len() < schema.len() {
        format!("{truncated:?} (truncated)")
    } else {
        format!("{truncated:?}")
    }
}

/// The module a slot's counts belong to, as `functions[]` renders it.
#[derive(Serialize)]
pub(super) struct ModuleRef {
    pub(super) dev: (u64, u64),
    pub(super) ino: u64,
    pub(super) sha256: Option<String>,
}

/// A row's exact attach target: the stable key of `functions[]`.
#[derive(Serialize)]
pub(super) struct TargetOut {
    /// The pinned object, identified as `discovery[].objects[]` does;
    /// `null` only when no pin identity was recorded for it.
    pub(super) object: Option<crate::plan::TargetObject>,
    /// Offset of the probed function inside that object's file.
    pub(super) file_offset: u64,
}

#[derive(Serialize)]
pub(super) struct FunctionOut {
    pub(super) names: Vec<String>,
    pub(super) aliased: bool,
    /// Which exact function this row counts — distinct for every row, named
    /// or not (review answer (c)).
    pub(super) target: TargetOut,
    /// Every table ordinal reaching `target`. A position, never a name: an
    /// unnamed row stays `["unknown"]`; two or more entries disclose that
    /// several ordinals share this target.
    pub(super) ordinals: Vec<crate::plan::SlotOrdinal>,
    /// `null` when two modules publish this target: the counts are real, the
    /// owner is not knowable, and guessing one would credit a provider's calls
    /// to another.
    pub(super) module: Option<ModuleRef>,
    /// True exactly when `module` is null because two modules claim the slot.
    pub(super) module_ambiguous: bool,
    /// True exactly when `module` is null because this allocated aggregate
    /// cell has no accepted sole owner at all — an unowned endpoint, never
    /// relabelled as two-module ambiguity. The three fields are an exact
    /// exclusive relation: nonnull/false/false, null/true/false, null/false/true.
    pub(super) module_unresolved: bool,
    /// Always false: every provider keeps its calls in the totals. Kept
    /// for readers that skip marked rows when they add up.
    pub(super) forwarding_layer: bool,
    pub(super) calls: u64,
    pub(super) errors: u64,
    pub(super) pending_returns: u64,
    pub(super) in_flight: u64,
    pub(super) latency_ns: Option<LatencyOut>,
    pub(super) rv_counts: std::collections::BTreeMap<String, u64>,
    /// `CKR_*` names for the `rv_counts` keys that have a registered
    /// name, keyed by the same 16-digit hex strings. Unregistered
    /// (vendor) codes are absent — their hex key is the verbatim
    /// rendering. Render-time presentation of already-captured values
    /// through the shared lookup; no new capture.
    pub(super) rv_names: std::collections::BTreeMap<String, String>,
    /// The Initialize claim, present only on rows that name `C_Initialize`
    /// with at least one positively counted return; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) initialization: Option<InitializationOut>,
    /// Why the row's names stayed `["unknown"]`, as stable tokens,
    /// sorted. Present exactly on unknown rows (absent, never null or
    /// empty, on named rows): unknown stays unknown only with a reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) unnamed_reasons: Vec<String>,
    /// Suppressed same-provider firings at this target (nested
    /// internal calls and tail-jump continuations). Present exactly
    /// when `--count-internal-calls` is on (zero included, so the
    /// option's presence is explicit per row); absent otherwise, and
    /// never added into `calls`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) internal_calls: Option<u64>,
}

#[derive(Serialize)]
pub(super) struct LatencyOut {
    /// Whether percentiles are bucket-approximated. Total/max retain their
    /// source's measurement and loss limits.
    pub(super) approximate: bool,
    pub(super) p50: Option<u64>,
    pub(super) p95: Option<u64>,
    pub(super) p99: Option<u64>,
    pub(super) total: u64,
    pub(super) max: u64,
}

/// The per-row Initialize claim: the outcome class over the row's own
/// completed calls plus the potential-provider likelihood. Render-time
/// only, from `rv_counts` already on the row — no new read, no new
/// retention. Absent (never null or false) unless the row names
/// `C_Initialize` with at least one positively counted return.
#[derive(Serialize)]
pub(super) struct InitializationOut {
    /// `ok`, `already_initialized`, `error`, or `mixed` (more than one
    /// class over the row's completed calls).
    pub(super) outcome: InitializationOutcome,
    /// Present and true exactly when at least one completed call returned
    /// CKR_OK or CKR_CRYPTOKI_ALREADY_INITIALIZED: a likelihood that the
    /// row's module behaves as a Cryptoki provider, never proof.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) potential_provider: Option<bool>,
}

/// The closed outcome vocabulary, shared by the JSON row and the live
/// marker so both stay exhaustive.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum InitializationOutcome {
    Ok,
    AlreadyInitialized,
    Error,
    Mixed,
}

impl InitializationOut {
    /// The live-table marker reports the outcome only; the provider
    /// column beside it names the file.
    pub(super) fn text_suffix(&self) -> &'static str {
        match self.outcome {
            InitializationOutcome::Ok => " [init: ok]",
            InitializationOutcome::AlreadyInitialized => " [init: already_initialized]",
            InitializationOutcome::Mixed => " [init: mixed]",
            InitializationOutcome::Error => " [init: error]",
        }
    }
}

/// Derives the Initialize claim from the row's own `rv_counts` alone.
/// Every positively counted return maps to exactly one class: CKR_OK is
/// `ok`, CKR_CRYPTOKI_ALREADY_INITIALIZED is `already_initialized`, and
/// anything else — including CKR_PENDING, for which the outcome
/// vocabulary has no word — is `error`. Zero counts assert nothing and
/// are ignored.
pub(super) fn initialization_out(
    names: &[String],
    rv_counts: &std::collections::BTreeMap<u64, u64>,
) -> Option<InitializationOut> {
    if !names.iter().any(|name| name == "C_Initialize") {
        return None;
    }
    let mut ok = false;
    let mut already = false;
    let mut error = false;
    for (&rv, &count) in rv_counts {
        if count == 0 {
            continue;
        }
        if rv == pkcs11_types::CkRv::OK.0 {
            ok = true;
        } else if rv == pkcs11_types::CkRv::CRYPTOKI_ALREADY_INITIALIZED.0 {
            already = true;
        } else {
            error = true;
        }
    }
    let classes = [ok, already, error].into_iter().filter(|&b| b).count();
    if classes == 0 {
        return None;
    }
    let outcome = if classes > 1 {
        InitializationOutcome::Mixed
    } else if ok {
        InitializationOutcome::Ok
    } else if already {
        InitializationOutcome::AlreadyInitialized
    } else {
        InitializationOutcome::Error
    };
    Some(InitializationOut {
        outcome,
        potential_provider: (ok || already).then_some(true),
    })
}

/// Per-name call/error/latency counts from the **aggregate BPF maps** —
/// the count authority in every mode (see module docs on `functions`
/// sourcing in both renderers). `modules` is the current compact
/// `evidence.discovery[]` snapshot, so stable `ModuleId`s are matched rather
/// than treated as vector offsets.
pub(super) fn functions_out(
    reports: &[SlotReport],
    modules: &[DiscoveredModule],
    count_internal: bool,
) -> Vec<FunctionOut> {
    reports
        .iter()
        .map(|r| FunctionOut {
            names: r.names.clone(),
            aliased: r.aliased,
            target: TargetOut {
                object: r.target_object.clone(),
                file_offset: r.file_offset,
            },
            ordinals: r.ordinals.clone(),
            module: r
                .module
                .and_then(|id| modules.iter().find(|module| module.id == id))
                .map(|m| ModuleRef {
                    dev: m.dev,
                    ino: m.ino,
                    sha256: m.sha256.clone(),
                }),
            // Kept next to `module` on purpose: a reader that only checks for a
            // null module must not have to know why it is null.
            module_ambiguous: r.module_ambiguous,
            module_unresolved: r.module_unresolved,
            forwarding_layer: false,
            calls: r.calls,
            errors: r.errors,
            pending_returns: r
                .rv_counts
                .get(&pkcs11_types::CkRv::PENDING.0)
                .copied()
                .unwrap_or(0),
            in_flight: r.in_flight,
            latency_ns: latency_out_for_mode(r),
            rv_counts: r
                .rv_counts
                .iter()
                .map(|(rv, n)| (format!("0x{rv:016x}"), *n))
                .collect(),
            rv_names: r
                .rv_counts
                .keys()
                .filter_map(|rv| {
                    crate::semantics_edge::rv_name(*rv).map(|name| (format!("0x{rv:016x}"), name))
                })
                .collect(),
            initialization: initialization_out(&r.names, &r.rv_counts),
            unnamed_reasons: r.unnamed_reasons.clone(),
            internal_calls: count_internal.then_some(r.internal_calls),
        })
        .collect()
}

/// `capture.modules[]`: the identity of every currently discovered module. A
/// projection of `evidence.discovery[]` rather than a second list, so the two
/// can never disagree about what this capture observed.
pub(super) fn capture_modules(ev: &Evidence) -> Vec<serde_json::Value> {
    ev.discovery
        .modules
        .iter()
        .map(|m| {
            serde_json::json!({
                "path": m.path,
                "dev": m.dev,
                "ino": m.ino,
                "sha256": m.sha256,
                "build_id": m.build_id,
            })
        })
        .collect()
}

/// Suppressed same-provider firings across rows (saturating): the
/// total the `--count-internal-calls` column/keys break down and the
/// default coverage line names when excluded.
pub(crate) fn internal_total_calls(reports: &[SlotReport]) -> u64 {
    reports
        .iter()
        .fold(0u64, |total, r| total.saturating_add(r.internal_calls))
}

/// Additive v3 `layer_totals`. `logical` is every call at every provider,
/// the sum of the `functions[]` rows. Who made a call is not recorded
/// (`made_by_recorded: false`), so nothing is set aside: `forwarding` stays
/// zero and is kept for readers of the earlier split. With
/// `--count-internal-calls`, suppressed same-provider firings sum beside
/// them under `internal`, never inside the totals.
pub(super) fn layer_totals_json(
    reports: &[SlotReport],
    modules: &[DiscoveredModule],
    count_internal: bool,
) -> serde_json::Value {
    let sum = crate::provider_sum::ProviderSum::of_rows(reports, modules);
    let mut totals = serde_json::json!({
        "logical": {"calls": sum.calls, "errors": sum.errors, "in_flight": sum.in_flight},
        "forwarding": {"calls": 0, "errors": 0, "in_flight": 0},
        "made_by_recorded": false,
    });
    if count_internal {
        totals["internal"] = serde_json::json!({"calls": internal_total_calls(reports)});
    }
    totals
}

/// Every report the tests make is checked: the total is the sum of the rows.
fn debug_check_totals(document: &serde_json::Value) {
    if cfg!(debug_assertions) {
        for field in ["calls", "errors", "in_flight"] {
            let rows = document["functions"]
                .as_array()
                .into_iter()
                .flatten()
                .fold(0u64, |total, row| {
                    total.saturating_add(row[field].as_u64().unwrap_or(0))
                });
            debug_assert_eq!(
                document["layer_totals"]["logical"][field].as_u64(),
                Some(rows),
                "layer_totals.logical.{field} is not the sum of functions[].{field}"
            );
        }
    }
}

pub fn json(
    reports: &[SlotReport],
    ev: &Evidence,
    capture: &CaptureMeta<'_>,
    count_internal: bool,
) -> serde_json::Value {
    // B2: the tree is the production streamer materialized, so every unit
    // and integration test exercises the production layout (key order,
    // section builders). The seal sites stream the same struct without
    // materializing. Machine-readable lane discriminator (SYSPLAN
    // residual F-12): the metrics lane embeds `Evidence` directly (the
    // two profile-only selection fields are absent) with a verdict
    // blind to selection state that still gates on descendant gaps.
    let envelope = evidence_envelope(metrics_evidence_base_value(ev), None, None);
    let streamer =
        StreamedMetricsReport::new(reports, ev, &envelope, capture, None, false, count_internal);
    let document =
        serde_json::to_value(&streamer).expect("the metrics streamer serializes to a value");
    debug_check_totals(&document);
    document
}

/// Only a protected accepted snapshot can supply this optional derived data.
/// Ordinary capture/trace evidence and all existing initializers stay intact.
pub(crate) fn with_counter_snapshot(
    mut document: serde_json::Value,
    snapshot: &crate::metrics::CaptureSnapshot,
) -> serde_json::Value {
    if let Some(collection) = snapshot.counter_collection() {
        document["evidence"]
            .as_object_mut()
            .expect("capture renderer emits an evidence object")
            .insert("counter_collection".into(), collection);
    }
    document
}

/// Optional legacy gap object, omitted when the legacy read was exact.
/// Counts and finite reason names only; zeros in the rows are unknown, not
/// exact, whenever this object is present.
pub(crate) fn with_legacy_snapshot(
    mut document: serde_json::Value,
    snapshot: &crate::metrics::CaptureSnapshot,
) -> serde_json::Value {
    if let Some(collection) = snapshot.legacy_collection() {
        document["evidence"]
            .as_object_mut()
            .expect("capture renderer emits an evidence object")
            .insert("legacy_collection".into(), collection);
    }
    document
}

/// Type-enforced versioned evidence (SYSPLAN residual F-08): the only input
/// `profile_json` accepts, so the profile lane can never silently regress
/// to embedding a raw `Evidence` by call-site discipline. The Python oracle
/// stays a second reader of the emitted shape.
pub struct VersionedEvidence<'a> {
    pub(super) ev: &'a Evidence,
    pub(super) value: serde_json::Value,
}

impl<'a> VersionedEvidence<'a> {
    pub fn wrap(ev: &'a Evidence) -> Self {
        Self {
            ev,
            value: versioned_evidence(ev),
        }
    }

    pub fn evidence(&self) -> &'a Evidence {
        self.ev
    }

    pub fn value(&self) -> &serde_json::Value {
        &self.value
    }

    /// Moves the versioned value out for the seal envelope, so the
    /// envelope takes ownership instead of cloning. The borrowed
    /// `Evidence` stays with the caller for its section builders.
    pub fn into_value(self) -> serde_json::Value {
        self.value
    }
}

/// 7.10b: the closed STATIC HINT split shape, shared by the
/// profile, metrics and trace lanes so the three can never drift
/// apart. Both the gap split and the PID target-exec split use it.
pub(super) fn static_hint_split_json(hints: &GapExeHints) -> serde_json::Value {
    serde_json::json!({
        "label": STATIC_HINT_LABEL,
        "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
        "links_provider": hints.links_provider,
        "links_pkcs11_loader": hints.links_pkcs11_loader,
        "no_static_link_within_scope": hints.no_static_link_within_scope,
        "unknown": hints.unknown,
    })
}

/// 7.10b: the closed exit-mapping split shape, shared like the hint
/// shape above.
pub(super) fn exit_mappings_split_json(split: &GapExitMappings) -> serde_json::Value {
    serde_json::json!({
        "mapped": split.mapped,
        "unknown": split.unknown,
    })
}

/// One mechanism id's aggregate stats, event-derived (see module docs):
/// the aggregate maps have no per-mechanism breakdown, only the ring
/// buffer / semantic state machine does.
#[derive(Serialize)]
pub(super) struct MechanismOut {
    /// Verbatim id — vendor ids survive unchanged, never renamed or dropped.
    pub(super) mechanism: u64,
    pub(super) mechanism_hex: String,
    /// The `CKM_*` name when the id is a known standard or listed
    /// vendor mechanism, else null — never guessed. Display only:
    /// naming never affects counts, publication or row presence, so a
    /// named vendor id still carries its number above.
    pub(super) name: Option<&'static str>,
    /// The BPF return path found this id in `MECH_SHAPE` (registry
    /// membership, parameter shape published). `false` marks an
    /// unregistered publication: numeric id plus call/error counts
    /// only, never decoded; the name above is display-only and
    /// independent of this flag.
    pub(super) registered: bool,
    /// Attribution basis for this row (ruling 2026-11-11 clause 3):
    /// `"standard_layout"` when every observation came through a
    /// slot authorized by standard-layout scan evidence only,
    /// `"manifest"` when a manifest/confirmed slot contributed.
    pub(super) attribution_basis: &'static str,
    /// Operation categories (`"sign"`, `"encrypt"`, ...) this id was seen
    /// initializing. Empty when only ever seen as an orphan operational
    /// call (no `*Init` observed in this capture).
    pub(super) ops: Vec<String>,
    pub(super) calls: u64,
    pub(super) errors: u64,
    pub(super) latency_ns: LatencyOut,
    /// `null` when no diagnostic parameter shape ever decoded for this
    /// mechanism id in this capture (unrecognized/absent shape, or every
    /// decode attempt failed) — unchanged from v1. Otherwise an array of
    /// shape-tagged parameter-combination objects, one per **distinct**
    /// combination of decoded scalar values observed, each carrying its
    /// own `count` — never an average or a "latest wins" value, since
    /// migration assessment needs the actual combos a mechanism was
    /// driven with. See `docs/schema/observed-profile-v2.md` for the
    /// per-shape field layout.
    pub(super) params: serde_json::Value,
    /// Why `params` is `null` (F-21), absent when it is an array:
    /// `policy` — the allowlisted capture policy disables parameter
    /// decoding; `no_shape` — no diagnostic shape is published for this id,
    /// so decoding was not attempted; `decode_failed` — a shape exists but
    /// every decode attempt failed. Never "nothing was passed".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) params_omitted: Option<&'static str>,
    pub(super) note: &'static str,
    /// Per-provider partition of `calls`/`errors`, in module-id order.
    /// Empty when no observation carried an attributable sole-owner
    /// module the document's discovery list names.
    pub(super) by_module: Vec<ByModuleOut>,
}

/// One provider's share of a mechanism row: the same `{dev, ino,
/// sha256}` module reference `functions[].module` uses, with that
/// provider's calls/errors for this id. Entries cover the attributed
/// subset of the row — observations on slots with no sole owner, or
/// whose owner the discovery list does not name, count in the row
/// totals but in no entry — so entry sums never exceed the row.
#[derive(Serialize)]
pub(super) struct ByModuleOut {
    pub(super) module: ModuleRef,
    pub(super) calls: u64,
    pub(super) errors: u64,
}

/// One decoded parameter combination, tagged by shape, with its
/// occurrence count. `None` for a shape code this phase does not decode
/// (should not occur: `param_combos` only ever stores shapes the BPF side
/// actually decoded) — filtered out by the caller, never emitted as a
/// guess.
pub(crate) fn param_combo_json(
    shape_code: u32,
    p0: u64,
    p1: u64,
    p2: u64,
    count: u64,
) -> Option<serde_json::Value> {
    match shape_code {
        p11scope_ebpf_common::shape::RSA_PKCS_PSS => Some(serde_json::json!({
            "shape": "rsa_pkcs_pss",
            "hash_alg": p0,
            "hash_alg_hex": format!("0x{p0:x}"),
            "mgf": p1,
            "salt_len": p2,
            "count": count,
        })),
        p11scope_ebpf_common::shape::GCM_V220 => Some(serde_json::json!({
            "shape": "gcm",
            "layout": "v2.20",
            "iv_len": p0,
            "aad_len": p1,
            "tag_bits": p2,
            "count": count,
        })),
        p11scope_ebpf_common::shape::GCM_V240 => Some(serde_json::json!({
            "shape": "gcm",
            "layout": "v2.40",
            "iv_len": p0,
            "aad_len": p1,
            "tag_bits": p2,
            "count": count,
        })),
        _ => None,
    }
}

/// Bit position (`attr_bool` module) -> the `CKA_*` name it stands for, in
/// the same order `crates/ebpf-common::attr_bool` declares them.
pub(super) const POLICY_BOOL_NAMES: &[(u32, &str)] = &[
    (p11scope_ebpf_common::attr_bool::TOKEN, "CKA_TOKEN"),
    (p11scope_ebpf_common::attr_bool::PRIVATE, "CKA_PRIVATE"),
    (p11scope_ebpf_common::attr_bool::SENSITIVE, "CKA_SENSITIVE"),
    (p11scope_ebpf_common::attr_bool::ENCRYPT, "CKA_ENCRYPT"),
    (p11scope_ebpf_common::attr_bool::DECRYPT, "CKA_DECRYPT"),
    (p11scope_ebpf_common::attr_bool::WRAP, "CKA_WRAP"),
    (p11scope_ebpf_common::attr_bool::UNWRAP, "CKA_UNWRAP"),
    (p11scope_ebpf_common::attr_bool::SIGN, "CKA_SIGN"),
    (p11scope_ebpf_common::attr_bool::VERIFY, "CKA_VERIFY"),
    (p11scope_ebpf_common::attr_bool::DERIVE, "CKA_DERIVE"),
    (
        p11scope_ebpf_common::attr_bool::EXTRACTABLE,
        "CKA_EXTRACTABLE",
    ),
];

#[derive(Serialize)]
pub(super) struct AttrTypeOut {
    pub(super) attr_type: u64,
    pub(super) attr_type_hex: String,
}

#[derive(Serialize)]
pub(super) struct PolicyBooleansOut {
    /// Policy-boolean attributes (`CKA_*` names) observed present-and-true
    /// on at least one call.
    pub(super) observed_true: Vec<&'static str>,
    /// Observed present-and-false on at least one call. Independent of
    /// `observed_true` — a name can legitimately appear in both when
    /// different calls asked for different values. A name absent from
    /// both lists was never present in a requested template at all in
    /// this capture — a real three-state, not a boolean default.
    pub(super) observed_false: Vec<&'static str>,
}

/// One template-bearing operation (`C_FindObjectsInit`, `C_CreateObject`,
/// `C_GenerateKey`, ...). Every field here is what the application
/// **requested** via its `CK_ATTRIBUTE` template — never the key's
/// effective policy, which the provider may reject, ignore, or override.
/// See `templates.note` in the top-level document and
/// `docs/schema/observed-profile-v2.md`.
#[derive(Serialize)]
pub(super) struct TemplateOut {
    pub(super) names: Vec<String>,
    pub(super) aliased: bool,
    pub(super) role: Option<&'static str>,
    /// Always `true`: an explicit, unambiguous marker (not just prose)
    /// that every field below is a request, never an effective policy.
    pub(super) requested: bool,
    /// Union of attribute *types* requested across every observed call
    /// for this operation — never a value, except the policy booleans
    /// below.
    pub(super) attr_types: Vec<AttrTypeOut>,
    pub(super) policy_booleans: PolicyBooleansOut,
    /// True when any observed call had `attr_total > attr_count` — a
    /// template longer than the capture's per-event cap. Also forces
    /// `evidence.templates_truncated` and `completeness: PARTIAL`.
    pub(super) truncated: bool,
}

/// `capture` section fields that aren't derived from `reports`/`ev`/`state`.
/// The discovered modules are not among them: they come from `ev.discovery`.
pub struct CaptureMeta<'a> {
    pub started: &'a str,
    pub ended: &'a str,
    pub kernel: &'a str,
    pub policy: CapturePolicy,
    /// Capture scope kind: `pid`, `cgroup`, or `system` (`Scope::kind`).
    pub scope: &'static str,
    /// The pid-scope target's caller identity, reconciled at report time
    /// from the attach-time read and the end-of-capture re-read.
    /// `None` for aggregate scopes (cgroup/system), which name no single
    /// caller by design. The renderer emits `capture.caller` only for
    /// pid scope with `Some`, so a stray `Some` can never leak a caller
    /// into an aggregate document.
    pub caller: Option<CaptureCaller>,
    /// Effective EVENTS ringbuf size in bytes (`--ring-bytes` or default).
    pub ring_bytes: u32,
    /// Effective capture-loop tick in ms (`--drain-interval-ms` or default).
    pub drain_interval_ms: u64,
}

/// The pid-scope target's caller identity: the `/proc/<pid>/exe` link
/// text at attach time — the program the capture started on — or the
/// finite reason it could not be read.
/// Exactly one of `exe`/`exe_unknown_reason` is `Some`. No PID number is
/// carried: profile and metrics reports do not publish raw PID/TID
/// (allowlist v1); the operator's own target pid is named on stderr
/// diagnostics only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureCaller {
    /// Target executable path at attach time, lossy UTF-8 from the exe
    /// link. Never relabeled by a later exec: calls the attach-time
    /// program made stay attributed to it.
    pub exe: Option<String>,
    /// Finite reason when `exe` is `None`, else `None`.
    pub exe_unknown_reason: Option<&'static str>,
    /// The executable file identity behind `exe`: `(st_dev, st_ino)` of
    /// the `/proc/<pid>/exe` target, read beside the link text. Internal
    /// exec evidence only, never serialized: `None` when `exe` is `None`
    /// or the identity read failed.
    pub exe_id: Option<(u64, u64)>,
    /// The end-of-capture exe when the re-read proved the target exec'd
    /// (the executable file identity changed between the two reads for
    /// one pinned process): text lines and the JSON caller name both
    /// programs from it. `None` without a proven exec, so the no-exec
    /// JSON keeps exactly its two keys.
    pub exec_to_exe: Option<String>,
}

/// True only when the two caller reads prove the target exec'd: both
/// name a known program, the names differ, and the executable file
/// identity (device + inode of the exe) changed between the reads for
/// the one pinned process. A pathname change alone — a rename or unlink
/// of the running executable — is not an exec, and an unreadable
/// identity on either side proves nothing either.
pub(super) fn caller_exec_proven(attach: &CaptureCaller, end: &CaptureCaller) -> bool {
    matches!(
        (&attach.exe, &end.exe, attach.exe_id, end.exe_id),
        (Some(attach_exe), Some(end_exe), Some(attach_id), Some(end_id))
            if attach_exe != end_exe && attach_id != end_id
    )
}

/// Reconcile the attach-time caller identity with the end-of-capture
/// re-read of the same pinned target. A proven exec — two different
/// known exes whose file identity changed between the reads — keeps the
/// attach-time exe: nothing says which program made which calls, so the
/// attach-time exe stays `exe` (calls the first program made are never
/// relabeled) and the end exe rides `exec_to_exe` for the plain-words
/// text transition and the JSON disclosure. Two known names with no
/// proven exec — the same program renamed or unlinked, or an unreadable
/// identity — keep the attach-time name with no transition claimed. An
/// unknown end read never erases a known attach exe (the target exited
/// after making its calls as that program); a known end read upgrades
/// an unknown attach without claiming an exec; two unknown reads keep
/// the attach-time reason. At most one transition is provable from two
/// reads: an intermediate program (A->B->C reads as A->C) and a re-exec of
/// the same path are invisible — and need no saying when the name is
/// unchanged.
pub fn reconcile_caller_exec(attach: &CaptureCaller, end: CaptureCaller) -> CaptureCaller {
    match (&attach.exe, &end.exe) {
        (Some(attach_exe), Some(end_exe)) if caller_exec_proven(attach, &end) => CaptureCaller {
            exe: Some(attach_exe.clone()),
            exe_unknown_reason: None,
            exe_id: attach.exe_id,
            exec_to_exe: Some(end_exe.clone()),
        },
        // Two known names with no proven exec: the same program renamed
        // or unlinked (same file identity), or an unreadable identity on
        // either side. A pathname change alone is not an exec, so the
        // attach-time name stays and no transition is claimed.
        (Some(_), Some(_)) => CaptureCaller {
            exe: attach.exe.clone(),
            exe_unknown_reason: None,
            exe_id: attach.exe_id,
            exec_to_exe: None,
        },
        // A known end read upgrades an unknown attach without claiming an
        // exec; anything else keeps the attach-time identity. A transition
        // rides only the reconcile that proved it from its own two reads:
        // keeping the attach identity never carries a stale one.
        (None, Some(_)) => CaptureCaller {
            exe: end.exe,
            exe_unknown_reason: None,
            exe_id: end.exe_id,
            exec_to_exe: None,
        },
        _ => CaptureCaller {
            exe: attach.exe.clone(),
            exe_unknown_reason: attach.exe_unknown_reason,
            exe_id: attach.exe_id,
            exec_to_exe: None,
        },
    }
}

/// `capture.caller`, present if and only if this is a pid-scope capture
/// with resolved caller identity: `{exe, exe_unknown_reason}` with
/// exactly one non-null, plus `exec_to_exe` naming the end-of-capture
/// program when the target exec'd mid-capture (absent, never null,
/// otherwise). Aggregate scopes emit no key — absent, never null — and
/// neither does a pid scope that resolved nothing. `exe` is the
/// attach-time program; per-program call counts are not attributed.
pub(super) fn caller_out(scope: &str, caller: Option<&CaptureCaller>) -> Option<serde_json::Value> {
    if scope != "pid" {
        return None;
    }
    let caller = caller?;
    let mut out = serde_json::json!({
        "exe": caller.exe.as_deref(),
        "exe_unknown_reason": caller.exe_unknown_reason,
    });
    if let Some(to) = caller.exec_to_exe.as_deref() {
        out["exec_to_exe"] = serde_json::Value::String(to.to_string());
    }
    Some(out)
}

/// The v2 `observed-profile.json` document. `functions` comes from the
/// aggregate maps (count authority); `mechanisms`/`sessions`/`logins`/
/// `cgroups` come from the semantic state machine, the only place that
/// reconstructs mechanism/session/login/cgroup context from the event
/// stream.
pub fn profile_json(
    reports: &[SlotReport],
    versioned: VersionedEvidence<'_>,
    state: &crate::semantics::State,
    capture: &CaptureMeta,
    count_internal: bool,
) -> serde_json::Value {
    // B2: the tree is the production streamer materialized, so every unit
    // and integration test exercises the production layout. The seal sites
    // stream the same struct without materializing. Machine-readable lane
    // discriminator (SYSPLAN residual F-12): the profile lane carries the
    // four versioned-only evidence fields with a selection-aware verdict.
    let ev = versioned.evidence();
    let envelope = evidence_envelope(versioned.into_value(), None, None);
    let streamer = StreamedProfileReport::new(
        reports,
        ev,
        &envelope,
        state,
        capture,
        None,
        false,
        count_internal,
    );
    let document =
        serde_json::to_value(&streamer).expect("the profile streamer serializes to a value");
    debug_check_totals(&document);
    document
}

/// B2: the `capture` section as a standalone value, including the
/// pid-scope caller when present. Shared by the tree builder and the
/// section streamer so the two can never drift.
pub(super) fn capture_section_value(
    ev: &Evidence,
    capture: &CaptureMeta,
    mode: &str,
) -> serde_json::Value {
    let mut value = serde_json::json!({
        "start": capture.started, "end": capture.ended, "mode": mode,
        "privacy_mode": capture.policy.privacy_mode(),
        "scope": capture.scope,
        "kernel": capture.kernel,
        "ring_bytes": capture.ring_bytes,
        "drain_interval_ms": capture.drain_interval_ms,
        "modules": capture_modules(ev),
    });
    if let Some(caller) = caller_out(capture.scope, capture.caller.as_ref()) {
        value["caller"] = caller;
    }
    value
}

/// B2: the metrics-lane evidence base (direct `Evidence` plus the
/// armed-only hoists), without snapshot or ledger transforms. Shared
/// by the seal sites and the envelope builder.
pub(crate) fn metrics_evidence_base_value(ev: &Evidence) -> serde_json::Value {
    let mut evidence = serde_json::to_value(ev).expect("Evidence serializes");
    let object = evidence
        .as_object_mut()
        .expect("metrics renderer emits an evidence object");
    // v0.7.2 metrics disclosure: the in-engine descendant-gap,
    // member-stop, rebuild-gap and learned-file counts ride the
    // v3-metrics evidence too, mirroring the profile builder —
    // only selection state stays profile-only. The learned counts
    // read zero on non-owned metrics (no owned proofs and no
    // fanotify drain exist there); owned-run metrics may stage via
    // run-tree learning, which is policy-independent. The rest are
    // live.
    object.insert("pid_descendant_gaps".into(), ev.pid_descendant_gaps.into());
    object.insert(
        "pid_descendant_gaps_admitted".into(),
        ev.pid_descendant_gaps_admitted.into(),
    );
    insert_exit_rescan_counts(object, ev);
    object.insert(
        "member_stop_attached".into(),
        ev.member_stop_attached.into(),
    );
    object.insert(
        "member_stop_unattached".into(),
        ev.member_stop_unattached.into(),
    );
    object.insert("multi_rebuild_gaps".into(), ev.multi_rebuild_gaps.into());
    object.insert(
        "learned_staged_files".into(),
        ev.learned_staged_files.into(),
    );
    object.insert("learned_event_loss".into(), ev.learned_event_loss.into());
    object.insert("learned_cap_skipped".into(), ev.learned_cap_skipped.into());
    object.insert("learned_proof_gaps".into(), ev.learned_proof_gaps.into());
    if let Some(hints) = ev.gap_exe_hints {
        object.insert("gap_exe_hints".into(), static_hint_split_json(&hints));
    }
    if let Some(split) = ev.discovery.gap_exit_mappings {
        object.insert("gap_exit_mappings".into(), exit_mappings_split_json(&split));
    }
    if let Some(hints) = ev.target_exec_hints {
        object.insert("target_exec_hints".into(), static_hint_split_json(&hints));
    }
    evidence
}

mod latency;
pub(super) use self::latency::{latency_out, latency_out_for_mode};
