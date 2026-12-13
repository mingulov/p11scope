//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render.rs

use super::*;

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
    /// True when this row counts calls at a forwarding layer (a closure
    /// array admitted beside watched providers): the logical call is the
    /// provider row it contains, counted once in `layer_totals.logical`.
    /// Additive within v3: consumers that sum `calls` across rows must
    /// skip `forwarding_layer` rows to count logical calls once.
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

pub(super) fn latency_out(
    buckets: &[u64; p11scope_ebpf_common::LATENCY_BUCKETS],
    total: u64,
    max: u64,
) -> LatencyOut {
    LatencyOut {
        approximate: true,
        p50: percentile_ns(buckets, 0.50),
        p95: percentile_ns(buckets, 0.95),
        p99: percentile_ns(buckets, 0.99),
        total,
        max,
    }
}

/// Availability follows the actual row's counter capability, never its values.
pub(super) fn latency_out_for_mode(report: &SlotReport) -> Option<LatencyOut> {
    match report.mode {
        CounterMode::Counts => None,
        CounterMode::Timestamps => Some(LatencyOut {
            approximate: false,
            p50: None,
            p95: None,
            p99: None,
            total: report.total_ns,
            max: report.max_ns,
        }),
        CounterMode::Latency => Some(latency_out(&report.buckets, report.total_ns, report.max_ns)),
    }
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
    forwarding: &std::collections::BTreeSet<ModuleId>,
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
            forwarding_layer: row_is_forwarding(r, forwarding, modules),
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

/// Additive v3 `layer_totals`: logical (provider) calls count once no
/// matter how many layers observed them; forwarding-layer calls stay
/// explicit beside them. Both layers keep their `functions[]` rows with
/// `forwarding_layer` labels, so the split is reproducible per row.
pub(super) fn layer_totals_json(
    reports: &[SlotReport],
    forwarding: &std::collections::BTreeSet<ModuleId>,
    modules: &[DiscoveredModule],
) -> serde_json::Value {
    let [
        (logical_calls, logical_errors, logical_open),
        (fwd_calls, fwd_errors, fwd_open),
    ] = layer_call_totals(reports, forwarding, modules);
    serde_json::json!({
        "logical": {"calls": logical_calls, "errors": logical_errors, "in_flight": logical_open},
        "forwarding": {"calls": fwd_calls, "errors": fwd_errors, "in_flight": fwd_open},
    })
}

pub fn json(reports: &[SlotReport], ev: &Evidence, capture: &CaptureMeta<'_>) -> serde_json::Value {
    // B2: the tree is the production streamer materialized, so every unit
    // and integration test exercises the production layout (key order,
    // section builders). The seal sites stream the same struct without
    // materializing. Machine-readable lane discriminator (SYSPLAN
    // residual F-12): the metrics lane embeds `Evidence` directly (the
    // two profile-only selection fields are absent) with a verdict
    // blind to selection state that still gates on descendant gaps.
    let envelope = evidence_envelope(metrics_evidence_base_value(ev), None, None);
    let streamer = StreamedMetricsReport::new(reports, ev, &envelope, capture, None, false);
    serde_json::to_value(&streamer).expect("the metrics streamer serializes to a value")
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

pub(crate) fn versioned_evidence(ev: &Evidence) -> serde_json::Value {
    let mut evidence = serde_json::to_value(ev).expect("Evidence serializes");
    let object = evidence.as_object_mut().expect("Evidence is an object");
    object.insert(
        "interface_selection".into(),
        serde_json::to_value(&ev.interface_selection).expect("selection evidence serializes"),
    );
    object.insert(
        "attach_mechanisms".into(),
        serde_json::json!(ev.attach_mechanisms),
    );
    object.insert(
        "attach_backend".into(),
        serde_json::to_value(&ev.attach_backend).expect("attach backend evidence serializes"),
    );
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
    // 6.14 Option B: present if and only if extensive mode armed. The
    // label and scope ride every publication (Row C); the counts never
    // feed shares, verdicts, or completeness.
    if let Some(hints) = ev.gap_exe_hints {
        object.insert("gap_exe_hints".into(), static_hint_split_json(&hints));
    }
    // 7.10b: the PID target-exec split rides the same shape. Present
    // if and only if the PID consumer armed; absent, never null,
    // otherwise. The counts never feed shares, verdicts, or
    // completeness.
    if let Some(hints) = ev.target_exec_hints {
        object.insert("target_exec_hints".into(), static_hint_split_json(&hints));
    }
    // 6.14 Option A: present if and only if extensive mode armed. A
    // kernel exit-time observation, not a hint: no label or scope
    // rides it, only the two counts, which never feed shares,
    // verdicts, or completeness.
    if let Some(split) = ev.discovery.gap_exit_mappings {
        object.insert("gap_exit_mappings".into(), exit_mappings_split_json(&split));
    }
    // B17 W2: present whenever the capture produced reload evidence:
    // a disclosed tainted identity, or nonzero count snapshots with
    // an empty identities list (mint exhaustion). Per-identity
    // entries plus the capture counts; the private image key never
    // renders, and the key never feeds shares, verdicts, or
    // completeness.
    if let Some(reload) = ev.instance_reload_not_excluded.as_ref() {
        let identities: Vec<serde_json::Value> = reload
            .identities
            .iter()
            .map(|entry| serde_json::json!({"file_slot": entry.file_slot, "ids": entry.ids}))
            .collect();
        object.insert(
            "instance_reload_not_excluded".into(),
            serde_json::json!({
                "continued_across_global": reload.continued_across_global,
                "joined_across_global": reload.joined_across_global,
                "identities": identities,
            }),
        );
    }
    evidence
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

pub(super) fn templates_out(state: &crate::semantics::State) -> Vec<TemplateOut> {
    state
        .templates()
        .values()
        .map(|t| TemplateOut {
            names: t.names.clone(),
            aliased: t.aliased,
            role: t.role,
            requested: true,
            attr_types: t
                .attr_types
                .iter()
                .map(|&ty| AttrTypeOut {
                    attr_type: ty,
                    attr_type_hex: format!("0x{ty:x}"),
                })
                .collect(),
            policy_booleans: PolicyBooleansOut {
                observed_true: POLICY_BOOL_NAMES
                    .iter()
                    .filter(|(bit, _)| t.bools_true & bit != 0)
                    .map(|(_, name)| *name)
                    .collect(),
                observed_false: POLICY_BOOL_NAMES
                    .iter()
                    .filter(|(bit, _)| t.bools_false & bit != 0)
                    .map(|(_, name)| *name)
                    .collect(),
            },
            truncated: t.truncated,
        })
        .collect()
}

#[derive(Serialize)]
pub(super) struct SessionsOut {
    pub(super) opened: u64,
    pub(super) inherited: u64,
    pub(super) closed: u64,
    pub(super) async_opened: u64,
    pub(super) peak_concurrent: u64,
    /// `opened + inherited - closed`: tracked arithmetic balance at capture end.
    pub(super) balance: u64,
}

/// One mechanism id's calls/errors, scoped to one cgroup —
/// `semantics::MechCallStat` rendered.
#[derive(Serialize)]
pub(super) struct CgroupMechOut {
    pub(super) mechanism: u64,
    pub(super) mechanism_hex: String,
    /// The `CKM_*` name when the id is a known standard or listed
    /// vendor mechanism, else null — never guessed. Same meaning as
    /// the top-level rows' `name`.
    pub(super) name: Option<&'static str>,
    /// The BPF return path found this id in `MECH_SHAPE` (registry
    /// membership). `false` marks an unregistered publication:
    /// numeric id plus call/error counts only, never decoded — the
    /// same flag as the top-level `mechanisms[]` rows, independent of
    /// the display-only name above.
    pub(super) registered: bool,
    /// Attribution basis for this cgroup's observations of the id,
    /// with the root-row rule: `"standard_layout"` when every
    /// observation in this cgroup came through a standard-layout
    /// slot, `"manifest"` when a confirmed slot contributed here.
    pub(super) attribution_basis: &'static str,
    pub(super) calls: u64,
    pub(super) errors: u64,
}

/// One `cgroup_id`'s breakdown — `semantics::CgroupStat` rendered. Exists
/// so one node-wide attach over a cgroup shared by several containers/pods
/// (e.g. two sharing one overlay2 image layer, hence one inode) can still
/// be split back out per container: see `docs/schema/observed-profile-v2.md`
/// and `docs/privacy/allowlist-v1.md`'s `cgroup_id` entry.
#[derive(Serialize)]
pub(super) struct CgroupOut {
    /// The raw kernel cgroup id — a directory inode number, not a
    /// sensitive value (see the allowlist doc). Verbatim, so a consumer
    /// can cross-reference it against its own container/pod inventory.
    pub(super) cgroup_id: u64,
    /// Best-effort label resolved by matching `cgroup_id` against
    /// `/sys/fs/cgroup` directory inodes at report time (`scope::label`).
    /// `null` when it cannot be resolved — e.g. the cgroup was already
    /// removed by report time (container exited mid-capture). Absent is
    /// fine; this never guesses, so a present label is always trustworthy.
    pub(super) label: Option<String>,
    /// Plain workload label parsed from the resolved path
    /// ([`crate::caller_metadata::workload_label_for_cgroup_path`]):
    /// pod UID + container id, lone container id, systemd unit, or the
    /// raw path for unknown shapes. `null` exactly when `label` is.
    pub(super) workload: Option<String>,
    /// Every event observed with this `cgroup_id`, regardless of kind.
    pub(super) calls: u64,
    pub(super) errors: u64,
    /// Calls counted for events whose process missed admission (including
    /// a zero identity cookie, a zero pid, a stale exec generation, a full
    /// history registry, or a closed generation): a subset of `calls`
    /// above, grouped per pod/unit in `-v` text.
    pub(super) unadmitted: u64,
    /// The subset of `calls` a mechanism could be attributed to.
    pub(super) mechanisms: Vec<CgroupMechOut>,
}

pub(super) fn cgroups_out(state: &crate::semantics::State) -> Vec<CgroupOut> {
    cgroups_out_with_live_root(state, std::path::Path::new("/sys/fs/cgroup"))
}

/// [`cgroups_out`] against an explicit live root: the test seam. The
/// live walk runs under `live_root`, so fixture cgroups resolve
/// without touching the host's `/sys/fs/cgroup`.
pub(super) fn cgroups_out_with_live_root(
    state: &crate::semantics::State,
    live_root: &std::path::Path,
) -> Vec<CgroupOut> {
    state
        .cgroups()
        .iter()
        .map(|(&cgroup_id, c)| {
            // Live first (current truth), retained fallback (exited
            // pods under churn); never a guess either way.
            let label = crate::scope::label(live_root, cgroup_id)
                .or_else(|| state.retained_cgroup_path(cgroup_id));
            let workload = label
                .as_deref()
                .map(crate::caller_metadata::workload_label_for_cgroup_path);
            CgroupOut {
                cgroup_id,
                label,
                workload,
                calls: c.calls,
                errors: c.errors,
                unadmitted: c.unadmitted,
                mechanisms: c
                    .mechanisms
                    .iter()
                    .map(|(&mechanism, m)| CgroupMechOut {
                        mechanism,
                        mechanism_hex: format!("0x{mechanism:x}"),
                        name: mechanism_name(mechanism),
                        registered: !m.unregistered,
                        attribution_basis: if m.attributed_standard_layout
                            && !m.attributed_confirmed
                        {
                            "standard_layout"
                        } else {
                            "manifest"
                        },
                        calls: m.calls,
                        errors: m.errors,
                    })
                    .collect(),
            }
        })
        .collect()
}

/// `-v` per-cgroup section for the final profile frame: one row per
/// cgroup with its workload label and counts, unknown paths degraded
/// to their numeric id, and kernel-dropped completions named as
/// unattributable. Empty when the state holds no cgroup rows.
/// Renders from the same rows the JSON report carries, so text and
/// JSON cannot drift.
pub(crate) fn cgroup_verbose_section(state: &crate::semantics::State, ev: &Evidence) -> String {
    cgroup_verbose_section_with_live_root(state, ev, std::path::Path::new("/sys/fs/cgroup"))
}

/// [`cgroup_verbose_section`] against an explicit live root: the test
/// seam. Fixture cgroups resolve without touching the host's
/// `/sys/fs/cgroup`, so a fixture inode can never collide with a live
/// host cgroup id.
pub(super) fn cgroup_verbose_section_with_live_root(
    state: &crate::semantics::State,
    ev: &Evidence,
    live_root: &std::path::Path,
) -> String {
    let rows = cgroups_out_with_live_root(state, live_root);
    if rows.is_empty() {
        return String::new();
    }
    let mut out = format!("Cgroups ({}):\n", rows.len());
    let mut missed = 0u64;
    for row in rows {
        missed = missed.saturating_add(row.unadmitted);
        let name = row
            .workload
            .unwrap_or_else(|| format!("cgroup {} (unknown)", row.cgroup_id));
        let mut line = format!(
            "  {}: {} calls, {} errors",
            escape_controls(&name),
            row.calls,
            row.errors
        );
        if row.unadmitted > 0 {
            line.push_str(&format!(", {} unadmitted", row.unadmitted));
        }
        out.push_str(&line);
        out.push('\n');
    }
    if missed > 0 || ev.semantic_capture_failures > 0 || ev.kernel_control.identity_unavailable > 0
    {
        out.push_str(&format!(
            "  ({} calls above missed process admission; {} semantic capture failures, {} kernel identity refusals; dropped calls carry no per-pod data)\n",
            missed, ev.semantic_capture_failures, ev.kernel_control.identity_unavailable
        ));
    }
    out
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
) -> serde_json::Value {
    // B2: the tree is the production streamer materialized, so every unit
    // and integration test exercises the production layout. The seal sites
    // stream the same struct without materializing. Machine-readable lane
    // discriminator (SYSPLAN residual F-12): the profile lane carries the
    // four versioned-only evidence fields with a selection-aware verdict.
    let ev = versioned.evidence();
    let envelope = evidence_envelope(versioned.into_value(), None, None);
    let streamer = StreamedProfileReport::new(reports, ev, &envelope, state, capture, None, false);
    serde_json::to_value(&streamer).expect("the profile streamer serializes to a value")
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

/// B2: the profile `mechanisms` rows. Extracted verbatim from
/// `profile_json` so the tree and the streamer share it.
pub(super) fn profile_mechanisms_out(
    state: &crate::semantics::State,
    ev: &Evidence,
    policy: crate::attach::CapturePolicy,
) -> Vec<MechanismOut> {
    state
        .mechanisms()
        .iter()
        .map(|(id, m)| {
            let combos: Vec<serde_json::Value> = m
                .param_combos
                .iter()
                .filter_map(|(&(sh, p0, p1, p2), &count)| param_combo_json(sh, p0, p1, p2, count))
                .collect();
            let (params, params_omitted, note) = if !policy.uses_unsafe_decoders() {
                (
                    serde_json::Value::Null,
                    Some("policy"),
                    "parameter decoding was disabled by allowlisted capture policy",
                )
            } else if combos.is_empty() {
                if state.mech_shapes().contains_key(id) {
                    (
                        serde_json::Value::Null,
                        Some("decode_failed"),
                        "this mechanism has a diagnostic parameter shape, but every decode \
                         attempt failed in this capture (see \
                         evidence.shape_decode_total_failures and \
                         evidence.shape_decode_failures); any successfully decoded values would \
                         be unvalidated pointer-derived metadata — never a partial decode",
                    )
                } else {
                    (
                        serde_json::Value::Null,
                        Some("no_shape"),
                        "this mechanism has no published diagnostic parameter shape; \
                         unvalidated pointer-derived decoding was not attempted, never a \
                         partial decode",
                    )
                }
            } else {
                (
                    serde_json::Value::Array(combos),
                    None,
                    "unvalidated pointer-derived metadata (RSA-PSS hash/MGF/salt, GCM \
                     IV/AAD/tag length); requested values as passed to the operation, never a \
                     partial decode",
                )
            };
            let by_module: Vec<ByModuleOut> = m
                .by_module
                .iter()
                .filter_map(|(id, cell)| {
                    ev.discovery
                        .modules
                        .iter()
                        .find(|module| module.id == *id)
                        .map(|found| ByModuleOut {
                            module: ModuleRef {
                                dev: found.dev,
                                ino: found.ino,
                                sha256: found.sha256.clone(),
                            },
                            calls: cell.calls,
                            errors: cell.errors,
                        })
                })
                .collect();
            MechanismOut {
                mechanism: *id,
                mechanism_hex: format!("0x{id:x}"),
                name: mechanism_name(*id),
                registered: !m.unregistered,
                attribution_basis: if m.attributed_standard_layout && !m.attributed_confirmed {
                    "standard_layout"
                } else {
                    "manifest"
                },
                ops: m.ops.iter().cloned().collect(),
                calls: m.calls,
                errors: m.errors,
                latency_ns: latency_out(&m.buckets, m.total_ns, m.max_ns),
                params,
                params_omitted,
                note,
                by_module,
            }
        })
        .collect()
}

/// B2: the profile `sessions` section. Shared by tree and streamer.
pub(super) fn profile_sessions_out(state: &crate::semantics::State) -> SessionsOut {
    let sessions = state.sessions();
    SessionsOut {
        opened: sessions.opened,
        inherited: sessions.inherited,
        closed: sessions.closed,
        async_opened: sessions.async_opened,
        peak_concurrent: sessions.peak_concurrent,
        balance: sessions
            .opened
            .saturating_add(sessions.inherited)
            .saturating_sub(sessions.closed),
    }
}

/// B2: the profile `logins` section. Shared by tree and streamer.
pub(super) fn profile_logins_out(
    state: &crate::semantics::State,
) -> std::collections::BTreeMap<String, u64> {
    state
        .logins()
        .iter()
        .map(|(user_type, n)| (user_type.to_string(), *n))
        .collect()
}

/// B2: the profile `templates` section as a value. Shared by tree and
/// streamer.
pub(super) fn profile_templates_value(
    state: &crate::semantics::State,
    policy: crate::attach::CapturePolicy,
) -> serde_json::Value {
    let operations = if policy.uses_unsafe_decoders() {
        serde_json::to_value(templates_out(state)).expect("templates serialize")
    } else {
        serde_json::Value::Array(Vec::new())
    };
    let note = if policy.uses_unsafe_decoders() {
        "unvalidated pointer-derived metadata: every field here is what the application \
         asked for via a CK_ATTRIBUTE template — never asserted as the key's effective \
         policy; the provider may reject, ignore, or override any of it (see the \
         `requested` marker on each operation)"
    } else {
        "template capture was disabled by allowlisted capture policy; an empty operation \
         list is not evidence that no template was used"
    };
    serde_json::json!({"note": note, "operations": operations})
}

/// B2: the sealed evidence envelope with this seal site's transforms
/// applied in today's order (counter, legacy, then selected detail).
/// The early site passes its snapshot option with no ledger; the main
/// site passes its snapshot with its ledger option. One owner for both
/// lanes: the caller moves its base value in (profile: the versioned
/// value via `into_value`; metrics: `metrics_evidence_base_value`), so
/// no clone and no `json!` re-serialization ever doubles it. Reuses the
/// existing document transforms on a minimal document so the envelope
/// can never drift from them.
pub(crate) fn evidence_envelope(
    base: serde_json::Value,
    snapshot_opt: Option<&crate::metrics::CaptureSnapshot>,
    ledger_opt: Option<&crate::metrics::selected_detail_driver::SelectionLedger>,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("evidence".to_string(), base);
    let mut document = serde_json::Value::Object(map);
    if let Some(snapshot) = snapshot_opt {
        document = with_counter_snapshot(document, snapshot);
        document = with_legacy_snapshot(document, snapshot);
    }
    if let Some(ledger) = ledger_opt {
        document = crate::metrics::selected_detail_driver::with_selected_detail(document, ledger);
    }
    // Move (not clone) the envelope out so its peak never doubles it.
    document
        .get_mut("evidence")
        .map(std::mem::take)
        .expect("envelope builder emits an evidence object")
}

/// Profile sections built on demand (everything except the evidence
/// envelope, which the caller holds). An enum, not strings, so a typo
/// in the order table is a compile error, never a seal-time panic (a
/// panic skips the rescue, which only runs on `Err`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ProfileSection {
    Capture,
    Cgroups,
    Functions,
    Lane,
    LayerTotals,
    Logins,
    Mechanisms,
    Schema,
    Sessions,
    Templates,
}

impl ProfileSection {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Cgroups => "cgroups",
            Self::Functions => "functions",
            Self::Lane => "lane",
            Self::LayerTotals => "layer_totals",
            Self::Logins => "logins",
            Self::Mechanisms => "mechanisms",
            Self::Schema => "schema",
            Self::Sessions => "sessions",
            Self::Templates => "templates",
        }
    }
}

/// One profile top-level key: a built section or the held envelope.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ProfileKey {
    Section(ProfileSection),
    Evidence,
}

impl ProfileKey {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
            Self::Section(section) => section.as_str(),
        }
    }
}

/// B2: top-level keys in sorted order for the profile lane. The
/// streamer emits in this order; `to_value` collects into a sorted map
/// (no `preserve_order`), so bytes match. Evidence rides third of
/// eleven, not last.
pub(super) const PROFILE_KEYS_SORTED: &[ProfileKey] = &[
    ProfileKey::Section(ProfileSection::Capture),
    ProfileKey::Section(ProfileSection::Cgroups),
    ProfileKey::Evidence,
    ProfileKey::Section(ProfileSection::Functions),
    ProfileKey::Section(ProfileSection::Lane),
    ProfileKey::Section(ProfileSection::LayerTotals),
    ProfileKey::Section(ProfileSection::Logins),
    ProfileKey::Section(ProfileSection::Mechanisms),
    ProfileKey::Section(ProfileSection::Schema),
    ProfileKey::Section(ProfileSection::Sessions),
    ProfileKey::Section(ProfileSection::Templates),
];

/// Metrics sections built on demand, like the profile enum above.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum MetricsSection {
    Capture,
    Functions,
    Lane,
    LayerTotals,
    Schema,
}

impl MetricsSection {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Functions => "functions",
            Self::Lane => "lane",
            Self::LayerTotals => "layer_totals",
            Self::Schema => "schema",
        }
    }
}

/// One metrics top-level key: a built section or the held envelope.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum MetricsKey {
    Section(MetricsSection),
    Evidence,
}

impl MetricsKey {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
            Self::Section(section) => section.as_str(),
        }
    }
}

/// B2: top-level keys in sorted order for the metrics lane.
pub(super) const METRICS_KEYS_SORTED: &[MetricsKey] = &[
    MetricsKey::Section(MetricsSection::Capture),
    MetricsKey::Evidence,
    MetricsKey::Section(MetricsSection::Functions),
    MetricsKey::Section(MetricsSection::Lane),
    MetricsKey::Section(MetricsSection::LayerTotals),
    MetricsKey::Section(MetricsSection::Schema),
];

/// B2: one profile section's value, built on demand. The caller holds
/// the evidence envelope and passes it separately; this builds every
/// other top-level key. Shared by the streamer (healthy and rescue —
/// one struct with an optional delivery mark) so the two can never
/// drift. Exhaustive over the section enum: no unknown key can panic.
pub(super) fn profile_section_value(
    key: ProfileSection,
    reports: &[crate::metrics::SlotReport],
    ev: &Evidence,
    state: &crate::semantics::State,
    capture: &CaptureMeta,
    forwarding: &std::collections::BTreeSet<ModuleId>,
) -> serde_json::Value {
    match key {
        ProfileSection::Capture => capture_section_value(ev, capture, "profile"),
        ProfileSection::Cgroups => {
            serde_json::to_value(cgroups_out(state)).expect("cgroups serialize")
        }
        ProfileSection::Functions => {
            serde_json::to_value(functions_out(reports, &ev.discovery.modules, forwarding))
                .expect("functions serialize")
        }
        ProfileSection::Lane => serde_json::Value::String("profile".to_string()),
        ProfileSection::LayerTotals => {
            layer_totals_json(reports, forwarding, &ev.discovery.modules)
        }
        ProfileSection::Logins => {
            serde_json::to_value(profile_logins_out(state)).expect("logins serialize")
        }
        ProfileSection::Mechanisms => {
            serde_json::to_value(profile_mechanisms_out(state, ev, capture.policy))
                .expect("mechanisms serialize")
        }
        ProfileSection::Schema => {
            serde_json::Value::String("p11scope/observed-profile/v3".to_string())
        }
        ProfileSection::Sessions => {
            serde_json::to_value(profile_sessions_out(state)).expect("sessions serialize")
        }
        ProfileSection::Templates => profile_templates_value(state, capture.policy),
    }
}

/// B2: one metrics section's value, like the profile helper above.
pub(super) fn metrics_section_value(
    key: MetricsSection,
    reports: &[crate::metrics::SlotReport],
    ev: &Evidence,
    capture: &CaptureMeta,
    forwarding: &std::collections::BTreeSet<ModuleId>,
) -> serde_json::Value {
    match key {
        MetricsSection::Capture => capture_section_value(ev, capture, "metrics"),
        MetricsSection::Functions => {
            serde_json::to_value(functions_out(reports, &ev.discovery.modules, forwarding))
                .expect("functions serialize")
        }
        MetricsSection::Lane => serde_json::Value::String("metrics".to_string()),
        MetricsSection::LayerTotals => {
            layer_totals_json(reports, forwarding, &ev.discovery.modules)
        }
        MetricsSection::Schema => {
            serde_json::Value::String("p11scope/observed-profile/v3-metrics".to_string())
        }
    }
}

/// B2: a profile report that serializes section by section, building
/// one section's value at a time. Only the evidence envelope is
/// materialized up front; every other section builds on demand inside
/// `Serialize`, so the peak is one large section plus the envelope. One
/// struct for both sinks: the healthy file pass leaves `delivery` as
/// `None`, while the stdout rescue carries `Some` mark, emitted in its
/// sorted position (third, between `cgroups` and `evidence`). R5 is
/// measured here, not rebuilt, and only when `measure` is set: each
/// built section updates `largest_section` via `json_value_bytes` as
/// it serializes (a `Cell`, not a lock; the seal is single-threaded),
/// so diagnostics never pay a second section build or a second cgroup
/// walk, and the default path pays no walk at all.
pub(crate) struct StreamedProfileReport<'a> {
    pub(super) reports: &'a [crate::metrics::SlotReport],
    pub(super) ev: &'a Evidence,
    pub(super) evidence: &'a serde_json::Value,
    pub(super) state: &'a crate::semantics::State,
    pub(super) capture: &'a CaptureMeta<'a>,
    pub(super) delivery: Option<serde_json::Value>,
    pub(super) measure: bool,
    pub(super) largest_section: std::cell::Cell<u64>,
}

impl<'a> StreamedProfileReport<'a> {
    pub(crate) fn new(
        reports: &'a [crate::metrics::SlotReport],
        ev: &'a Evidence,
        evidence: &'a serde_json::Value,
        state: &'a crate::semantics::State,
        capture: &'a CaptureMeta<'a>,
        delivery: Option<serde_json::Value>,
        measure: bool,
    ) -> Self {
        Self {
            reports,
            ev,
            evidence,
            state,
            capture,
            delivery,
            measure,
            largest_section: std::cell::Cell::new(0),
        }
    }

    /// The largest non-evidence section seen while serializing, in
    /// `json_value_bytes` units for R5. Zero until serialized with
    /// measuring on; stays zero when `measure` is false.
    pub(crate) fn largest_section_bytes(&self) -> u64 {
        self.largest_section.get()
    }
}

impl serde::Serialize for StreamedProfileReport<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let forwarding = forwarding_module_ids(self.ev, self.reports);
        let len = PROFILE_KEYS_SORTED.len() + usize::from(self.delivery.is_some());
        let mut map = serializer.serialize_map(Some(len))?;
        let mut delivery_emitted = false;
        for key in PROFILE_KEYS_SORTED {
            if !delivery_emitted
                && let Some(delivery) = self.delivery.as_ref()
                && key.as_str() > "delivery"
            {
                map.serialize_entry("delivery", delivery)?;
                delivery_emitted = true;
            }
            match key {
                ProfileKey::Evidence => {
                    map.serialize_entry("evidence", self.evidence)?;
                }
                ProfileKey::Section(section) => {
                    let value = profile_section_value(
                        *section,
                        self.reports,
                        self.ev,
                        self.state,
                        self.capture,
                        &forwarding,
                    );
                    if self.measure {
                        let bytes = crate::memory_counters::json_value_bytes(&value);
                        self.largest_section
                            .set(self.largest_section.get().max(bytes));
                    }
                    map.serialize_entry(section.as_str(), &value)?;
                }
            }
        }
        if !delivery_emitted && let Some(delivery) = self.delivery.as_ref() {
            map.serialize_entry("delivery", delivery)?;
        }
        map.end()
    }
}

/// B2: a metrics report that serializes section by section, like the
/// profile streamer above. `delivery` sorts second here, between
/// `capture` and `evidence`. The section walk for R5 runs only when
/// `measure` is set, like the profile streamer.
pub(crate) struct StreamedMetricsReport<'a> {
    pub(super) reports: &'a [crate::metrics::SlotReport],
    pub(super) ev: &'a Evidence,
    pub(super) evidence: &'a serde_json::Value,
    pub(super) capture: &'a CaptureMeta<'a>,
    pub(super) delivery: Option<serde_json::Value>,
    pub(super) measure: bool,
    pub(super) largest_section: std::cell::Cell<u64>,
}

impl<'a> StreamedMetricsReport<'a> {
    pub(crate) fn new(
        reports: &'a [crate::metrics::SlotReport],
        ev: &'a Evidence,
        evidence: &'a serde_json::Value,
        capture: &'a CaptureMeta<'a>,
        delivery: Option<serde_json::Value>,
        measure: bool,
    ) -> Self {
        Self {
            reports,
            ev,
            evidence,
            capture,
            delivery,
            measure,
            largest_section: std::cell::Cell::new(0),
        }
    }

    /// The largest non-evidence section seen while serializing, like the
    /// profile getter above: zero unless serialized with measuring on.
    pub(crate) fn largest_section_bytes(&self) -> u64 {
        self.largest_section.get()
    }
}

impl serde::Serialize for StreamedMetricsReport<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let forwarding = forwarding_module_ids(self.ev, self.reports);
        let len = METRICS_KEYS_SORTED.len() + usize::from(self.delivery.is_some());
        let mut map = serializer.serialize_map(Some(len))?;
        let mut delivery_emitted = false;
        for key in METRICS_KEYS_SORTED {
            if !delivery_emitted
                && let Some(delivery) = self.delivery.as_ref()
                && key.as_str() > "delivery"
            {
                map.serialize_entry("delivery", delivery)?;
                delivery_emitted = true;
            }
            match key {
                MetricsKey::Evidence => {
                    map.serialize_entry("evidence", self.evidence)?;
                }
                MetricsKey::Section(section) => {
                    let value = metrics_section_value(
                        *section,
                        self.reports,
                        self.ev,
                        self.capture,
                        &forwarding,
                    );
                    if self.measure {
                        let bytes = crate::memory_counters::json_value_bytes(&value);
                        self.largest_section
                            .set(self.largest_section.get().max(bytes));
                    }
                    map.serialize_entry(section.as_str(), &value)?;
                }
            }
        }
        if !delivery_emitted && let Some(delivery) = self.delivery.as_ref() {
            map.serialize_entry("delivery", delivery)?;
        }
        map.end()
    }
}
