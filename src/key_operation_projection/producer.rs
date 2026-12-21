//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/key_operation_projection.rs

use super::*;
use crate::semantics_key_use::{FeedMode, JointStaging, KeyUseReducer};
use crate::semantics_objects::{
    Attribution, Birth, CreationFamily, FieldSource, FieldState, FieldValue, Lifetime,
    MetadataView, ObjectGap, ObjectProjection, ObjectView, QueryStatus, SessionOrigin,
    SessionState, SessionView, ViewOrigin, field_index,
};
use p11scope_ebpf_common::object_policy::{SafeAttributeKind, SafeCurve};

/// The linked entry for suites that stage feeds without a
/// registry (no folded evidence exists there): the 0.6.0 world
/// the committed suites model. Production lanes commit through
/// `commit_with_journal_linked` with the lane's folded evidence
/// and latched linkage.
#[cfg(test)]
pub(crate) fn commit(
    revision: u64,
    stagings: &[&JointStaging],
    model: &ObjectProjection,
    keyuse: &KeyUseReducer,
) -> ObjectObservations {
    commit_with_journal_linked(
        revision,
        stagings,
        model,
        keyuse,
        &crate::discovery::caller_registry::instance_input::FoldedJointEvidence::default(),
        true,
    )
}

/// Commit one immutable revision from the live reducers: the one
/// typed producer-to-projection mapping. Status derives from the
/// capture-wide feed census plus refusal evidence: any Joint
/// feed carries object authority (S1Only siblings contribute
/// unknown-key S1 facts, never a refusal); with no Joint feed
/// the reason names the loss. Rows aggregate per-operation
/// reducer state into frozen aggregate rows; budgets measure.
/// With no Joint feed, no loss, no fallback and no retained
/// evidence the reason is `journal_unavailable` without a linked
/// producer (OD33/R-50) and `bootstrap_unavailable` with one.
/// Folded departed feeds lend their final authority and counters
/// beside the live census, so a retirement never hides proved rows
/// or erases named loss; only the live `joint` census drops the
/// folded feed. A clean folded history with retained evidence
/// stands as history under `populated`; retained evidence with
/// no live Joint feed and no folded history is partial with
/// `live_joint_feed_absent`, never unavailable. Every other
/// census maps exactly as before.
pub(crate) fn commit_with_journal_linked(
    revision: u64,
    stagings: &[&JointStaging],
    model: &ObjectProjection,
    keyuse: &KeyUseReducer,
    folded: &crate::discovery::caller_registry::instance_input::FoldedJointEvidence,
    journal_linked: bool,
) -> ObjectObservations {
    let evidence = keyuse.evidence();
    let joint = stagings
        .iter()
        .any(|staging| staging.mode() == FeedMode::Joint);
    // A tripped no-progress watchdog held the lane for exit: its
    // feeds left Joint for good, so the census is partial under
    // lost authority, the exact rows kept beside the counts. A
    // semantic loss that disposed staged history while the feed
    // stays Joint is lost authority too: a current-segment
    // `record_lost` never sits under `populated`. A clean resume
    // clears the latches and baselines disposed history: the
    // closed segment stays counted beside a populated section.
    // A folded feed's ended segment lends the same authority.
    let lost = stagings.iter().any(|staging| {
        staging.degraded_loss()
            || staging.watchdog_tripped()
            || staging.history_disposed_since_resume() > 0
    }) || folded.lost();
    let fallback = stagings.iter().any(|staging| staging.fell_back()) || folded.fell_back();
    let mut unattributed = collect_unattributed(stagings);
    for (reason, count) in folded.rows() {
        if count == 0 {
            continue;
        }
        if let Some(row) = unattributed.iter_mut().find(|row| row.reason == reason) {
            row.count = row.count.saturating_add(count);
        } else {
            unattributed.push(UnattributedRow { reason, count });
        }
    }
    // Folded-only reasons join at the tail above; restore the
    // frozen publication order (same sort as `add_unattributed`).
    unattributed.sort_by_key(|row| {
        UNATTRIBUTED_REASONS
            .iter()
            .position(|known| *known == row.reason)
            .unwrap_or(usize::MAX)
    });
    // Joint never stops as a whole: a feed that fell back or lost
    // authority keeps every already-attributed and S1-preserved
    // row under `partial`, with its unattributed calls counted
    // beside them. Only a census with no evidence at all (no
    // rows, no sessions, no counted loss, no model gaps) stays
    // unavailable. Model gaps are per-key loss evidence (a
    // pending key voided as OutcomeLost): a view with named
    // gaps degrades to partial, never voids to unavailable.
    let has_evidence = !unattributed.is_empty()
        || !keyuse.aggregates().is_empty()
        || keyuse
            .unknown_counters()
            .iter()
            .any(|counters| counters.is_live())
        || !model.sessions.is_empty()
        || !model.objects.is_empty()
        || !model.gaps.is_empty();
    // A proved folded Joint history carries the same row-budget
    // authority as a live Joint feed: the capture-wide reducer
    // still records refused rows after the last feed folds, so
    // the status must not clear to populated while refusals
    // stand. The live census stays separate, and a never-Joint
    // capture still bootstraps below.
    let joint_or_history = joint || folded.joint_history();
    let (status, reason) = if joint_or_history && evidence.partial {
        (ObsStatus::Partial, "row_budget_exhausted")
    } else if joint && lost {
        (ObsStatus::Partial, "authority_lost")
    } else if joint && fallback {
        (ObsStatus::Partial, "proof_refused_fallback")
    } else if joint {
        (ObsStatus::Populated, "none")
    } else if lost && has_evidence {
        (ObsStatus::Partial, "authority_lost")
    } else if fallback && has_evidence {
        (ObsStatus::Partial, "proof_refused_fallback")
    } else if lost {
        (ObsStatus::Unavailable, "authority_lost")
    } else if fallback {
        (ObsStatus::Unavailable, "proof_refused_fallback")
    } else if has_evidence && folded.joint_history() {
        // The last Joint feed folded cleanly: no live feed, no
        // loss, but proved rows survive. They stand as history
        // under `populated`, never as a bootstrap that never
        // started.
        (ObsStatus::Populated, "none")
    } else if has_evidence {
        // Retained folded-Joint rows, objects, sessions or
        // counts with no live Joint feed and no folded
        // history: partial with the named reason, never
        // unavailable (only a census with no evidence at all
        // stays unavailable).
        (ObsStatus::Partial, "live_joint_feed_absent")
    } else if journal_linked {
        (ObsStatus::Unavailable, "bootstrap_unavailable")
    } else {
        (ObsStatus::Unavailable, "journal_unavailable")
    };
    let mut observations = ObjectObservations {
        revision,
        status,
        reason,
        sessions: model.sessions.iter().map(session_row).collect(),
        objects: model.objects.iter().map(object_row).collect(),
        key_operations: Vec::new(),
        unknown_key_operations: Vec::new(),
        unattributed,
        gaps: Vec::new(),
        gaps_suppressed: 0,
        budgets: ObsBudgets {
            key_limit: keyuse.capacity(),
            key_occupied: keyuse.aggregates().len(),
            key_refused: evidence.rows_refused,
            object_limit: crate::semantics_objects::ObjectLimits::policy().object_records,
            object_occupied: model.objects.len(),
            object_refused: model.gap(ObjectGap::ObjectCapacity),
            unknown_occupied: 0,
            encoded_bytes: 0,
        },
    };
    observations.sessions.sort_by_key(|row| row.session);
    observations.objects.sort_by_key(|row| row.object);
    aggregate_key_use(&mut observations, model, keyuse);
    collect_gaps(&mut observations, model);
    observations.budgets.unknown_occupied = observations.unknown_key_operations.len();
    observations.budgets.encoded_bytes = super::measure(&observations);
    observations
}

/// Count what no per-key row can claim, per finite reason, from
/// the feeds' retained counters. Derived only from counts
/// already retained — no new capture. Zero reasons are omitted.
pub(crate) fn unattributed(stagings: &[&JointStaging]) -> Vec<UnattributedRow> {
    collect_unattributed(stagings)
}

fn collect_unattributed(stagings: &[&JointStaging]) -> Vec<UnattributedRow> {
    let sum = |pick: &dyn Fn(&JointStaging) -> u64| {
        stagings
            .iter()
            .fold(0u64, |total, staging| total.saturating_add(pick(staging)))
    };
    let counts: [(&str, u64); 5] = [
        (
            "started_before_attach",
            sum(&|staging| staging.pre_attach_direct()),
        ),
        (
            "record_lost",
            sum(&|staging| {
                staging
                    .history_disposed()
                    .saturating_add(staging.degraded_loss_direct())
            }),
        ),
        (
            "watchdog_no_progress",
            sum(&|staging| staging.watchdog_unsealed()),
        ),
        (
            "unmodelled_call_shape",
            sum(&|staging| staging.unsealable_direct()),
        ),
        (
            "proof_refused_fallback",
            sum(&|staging| {
                staging
                    .fallback_replayed()
                    .saturating_add(staging.degraded_fallback_direct())
            }),
        ),
    ];
    counts
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .map(|(reason, count)| UnattributedRow { reason, count })
        .collect()
}

/// Render the reducer's retained aggregate buckets and fixed
/// unknown summaries into proved-key rows and capture-wide
/// unknown rows. The reducer partitions terminals once per
/// primary operation role at close time; this mapping only
/// renders (sorted, stable) — it never re-partitions.
fn aggregate_key_use(
    observations: &mut ObjectObservations,
    model: &ObjectProjection,
    keyuse: &KeyUseReducer,
) {
    use crate::semantics_key_use::{UNKNOWN_CATEGORIES, UNKNOWN_REASONS};
    let live: std::collections::BTreeSet<u64> =
        model.objects.iter().map(|view| view.id.as_u64()).collect();
    let mut dangling = 0u64;
    let mut key_rows: Vec<KeyAggRow> = Vec::with_capacity(keyuse.aggregates().len());
    for (bucket, counters) in keyuse.aggregates() {
        if !live.contains(&bucket.object) {
            dangling = dangling.saturating_add(counters.started);
        }
        key_rows.push(KeyAggRow {
            instance: bucket.instance.label(),
            object: bucket.object,
            category: bucket.category,
            role: bucket.role,
            metadata_at_use: bucket.metadata,
            unit: crate::semantics_key_use::unit_for(bucket.category),
            started: counters.started,
            completed: counters.completed,
            failed: counters.failed,
            cancelled: counters.cancelled,
            unknown: counters.unknown,
            active: counters.active,
            key_join_lost: counters.key_join_lost,
            inferred: Some(
                keyuse
                    .inferred_map()
                    .get(bucket)
                    .cloned()
                    .unwrap_or_default(),
            ),
            type_established: keyuse.type_established_at_use(bucket),
        });
    }
    key_rows.sort_by(|a, b| {
        (&a.instance, a.object, a.category, a.role, a.metadata_at_use).cmp(&(
            &b.instance,
            b.object,
            b.category,
            b.role,
            b.metadata_at_use,
        ))
    });
    let mut unknown_rows = Vec::new();
    let ever_live = keyuse.unknown_ever_live();
    for (index, counters) in keyuse.unknown_counters().iter().enumerate() {
        // Live summaries emit; drained summaries emit their
        // zero-active replacement iff the cumulative consumer
        // already saw them live (N9) — never stale activity.
        if !counters.is_live() && !ever_live[index] {
            continue;
        }
        let category = UNKNOWN_CATEGORIES[index / UNKNOWN_REASONS.len()];
        let reason = UNKNOWN_REASONS[index % UNKNOWN_REASONS.len()];
        // Commit-time only: inline detail arrives in first-seen
        // order, so the row sorts it by id here.
        let len = usize::from(counters.mech_len);
        let mut mechanisms: Vec<UnknownMechCount> = counters.mechs[..len]
            .iter()
            .map(|(id, terminals)| UnknownMechCount {
                mechanism: *id,
                terminals: *terminals,
            })
            .collect();
        mechanisms.sort_by_key(|entry| entry.mechanism);
        unknown_rows.push(UnknownAggRow {
            category,
            reason,
            unit: crate::semantics_key_use::unit_for(category),
            completed: counters.completed,
            failed: counters.failed,
            cancelled: counters.cancelled,
            unknown: counters.unknown,
            active: counters.active,
            mechanisms,
        });
    }
    unknown_rows.sort_by(|a, b| (a.category, a.reason).cmp(&(b.category, b.reason)));
    observations.key_operations = key_rows;
    observations.unknown_key_operations = unknown_rows;
    observations.budgets.unknown_occupied = observations.unknown_key_operations.len();
    if dangling > 0 {
        observations.gaps.push(GapRow {
            subject: "key_operation",
            reason: "pruned_object_referenced",
            repeats: dangling,
        });
    }
    // Corroboration mismatches are a counted residual, never a
    // conflict and never a coverage loss (no partial).
    let mismatches = keyuse.key_use_evidence().corroboration_mismatches;
    if mismatches > 0 {
        observations.gaps.push(GapRow {
            subject: "key_operation",
            reason: "corroboration_mismatch",
            repeats: mismatches,
        });
    }
    // Refused wrapped-material parks are inference-side, never
    // row loss (no partial): the count publishes as a named gap.
    let parks_refused = keyuse.key_use_evidence().parked_refused;
    if parks_refused > 0 {
        observations.gaps.push(GapRow {
            subject: "key_operation",
            reason: "wrapped_park_refused",
            repeats: parks_refused,
        });
    }
    // Refused unknown-mechanism detail is inference-side, never
    // row loss (no partial): the count publishes as a named gap.
    let mech_refused = keyuse.key_use_evidence().unknown_mechanism_refused;
    if mech_refused > 0 {
        observations.gaps.push(GapRow {
            subject: "key_operation",
            reason: "unknown_mechanism_rows_refused",
            repeats: mech_refused,
        });
    }
    // The row shape follows the same version decision as the
    // snapshot, marker and stream ([`observations_version`]):
    // v7 keeps the inferred keys on every proved row, whether a
    // row carries non-blank content or a v7-only gap does, so a
    // gap-driven v7 section still renders all 15 keys per row —
    // and v9 keeps them too: v9 is v7 vocabulary plus unknown
    // detail and the same-thread-nested reason, so every v9
    // proved row renders all 15 keys even without v7 content
    // (GLM R2 F1). Below v7/v9 every row drops its keys
    // (uniform fill above, frozen 13 below). Model gaps are
    // collected after this, so the v9 model-gap trigger is read
    // from the `model` projection parameter; the unknown-row
    // trigger is already in `observations`. The key-side gaps
    // sort before model gaps under the 256-cap, so this
    // decision equals the final one.
    let v7 = observations.key_operations.iter().any(|row| {
        row.inferred
            .as_ref()
            .is_some_and(|keys| keys.is_v7_content())
    }) || has_v7_gap_content(observations);
    let v9 = has_v9_content(observations)
        || has_v9_unknown_content(observations)
        || model.gap(ObjectGap::SameThreadNested) > 0;
    if !(v7 || v9) {
        for row in &mut observations.key_operations {
            row.inferred = None;
        }
    }
}

/// Model gaps plus key-side scope facts, sorted, bounded (the
/// key-side pruned-reference row is pushed during aggregation).
fn collect_gaps(observations: &mut ObjectObservations, model: &ObjectProjection) {
    for (gap, count) in &model.gaps {
        observations.gaps.push(GapRow {
            subject: "model",
            reason: gap_label(*gap),
            repeats: *count,
        });
    }
    observations
        .gaps
        .sort_by(|a, b| (a.subject, a.reason).cmp(&(b.subject, b.reason)));
    if observations.gaps.len() > super::GAPS_CAPACITY {
        let suppressed = observations.gaps.len() - super::GAPS_CAPACITY;
        observations.gaps.truncate(super::GAPS_CAPACITY);
        observations.gaps_suppressed = observations
            .gaps_suppressed
            .saturating_add(suppressed as u64);
    }
}

fn session_row(view: &SessionView) -> SessionRow {
    SessionRow {
        session: view.id.as_u64(),
        origin: match view.origin {
            SessionOrigin::Opened => "opened",
            SessionOrigin::FirstObserved => "first_observed",
        },
        status: match view.state {
            SessionState::Live => "live",
            SessionState::Closed => "closed",
            SessionState::Ended(_) => "lost",
        },
    }
}

fn object_row(view: &ObjectView) -> ObjectRow {
    let mut requested = metadata_block(
        &view.requested,
        &view.requested,
        view.creation_truncated,
        view.creation_partly_read,
        &view.creation_seen,
    );
    let mut established = metadata_block(
        &view.established,
        &view.requested,
        view.creation_truncated,
        view.creation_partly_read,
        &view.creation_seen,
    );
    apply_curve_reason(view, &mut requested, &mut established);
    ObjectRow {
        object: view.id.as_u64(),
        session: view.session.as_u64(),
        origin: match view.origin {
            ViewOrigin::Created(_) => "created",
            ViewOrigin::FirstObserved => "first_observed",
        },
        creation: match view.origin {
            ViewOrigin::Created(CreationFamily::Create) => Some("create"),
            ViewOrigin::Created(CreationFamily::Copy) => Some("copy"),
            ViewOrigin::Created(CreationFamily::Generate) => Some("generate"),
            ViewOrigin::Created(CreationFamily::GeneratePair) => Some("generate_pair"),
            ViewOrigin::Created(CreationFamily::Derive) => Some("derive"),
            ViewOrigin::Created(CreationFamily::Unwrap) => Some("unwrap"),
            ViewOrigin::Created(CreationFamily::Encapsulate) => Some("encapsulate"),
            ViewOrigin::Created(CreationFamily::Decapsulate) => Some("decapsulate"),
            ViewOrigin::FirstObserved => None,
        },
        birth: match view.birth {
            Birth::Observed { start_ns, end_ns } => Some((start_ns, end_ns)),
            Birth::Unknown => None,
        },
        lifetime: match view.lifetime {
            Lifetime::Live => "live",
            Lifetime::Destroyed => "destroyed",
            Lifetime::AccessEnded(_) => "access_ended",
            Lifetime::Retired(_) => "retired",
        },
        lifetime_reason: match view.lifetime {
            Lifetime::AccessEnded(reason) | Lifetime::Retired(reason) => Some(gap_label(reason)),
            Lifetime::Live | Lifetime::Destroyed => None,
        },
        attribution: match view.attribution {
            Attribution::Valid => "valid",
            Attribution::Downgraded(_) => "downgraded",
        },
        attribution_reason: match view.attribution {
            Attribution::Downgraded(reason) => Some(gap_label(reason)),
            Attribution::Valid => None,
        },
        requested,
        established,
        queries: QueriesBlock {
            class: query_label(view.queries[field_index(SafeAttributeKind::Class)]),
            key_type: query_label(view.queries[field_index(SafeAttributeKind::KeyType)]),
            token: query_label(view.queries[field_index(SafeAttributeKind::Token)]),
            value_len: query_label(view.queries[field_index(SafeAttributeKind::ValueLen)]),
            modulus_bits: query_label(view.queries[field_index(SafeAttributeKind::ModulusBits)]),
            ec_params: query_label(view.queries[field_index(SafeAttributeKind::EcParams)]),
            parameter_set: query_label(view.queries[field_index(SafeAttributeKind::ParameterSet)]),
        },
        label: view.label.map(crate::semantics_key_use::metadata_label),
        successful_references: view.references,
        successful_key_references: view.key_uses,
        accessing_sessions: view.accessing_sessions as u64,
        creation_truncated: view.creation_truncated,
    }
}

fn metadata_block(
    view: &MetadataView,
    requested: &MetadataView,
    truncated: bool,
    partly_read: bool,
    seen: &[bool; crate::semantics_objects::METADATA_FIELDS],
) -> MetadataBlock {
    let field = |kind: SafeAttributeKind| {
        metadata_field(
            view.field(kind),
            view.source(kind),
            unknown_reason(
                view.field(kind),
                requested.field(kind),
                truncated,
                partly_read,
                seen[field_index(kind)],
            ),
        )
    };
    MetadataBlock {
        class: field(SafeAttributeKind::Class),
        key_type: field(SafeAttributeKind::KeyType),
        token: field(SafeAttributeKind::Token),
        value_len: field(SafeAttributeKind::ValueLen),
        modulus_bits: field(SafeAttributeKind::ModulusBits),
        ec_params: field(SafeAttributeKind::EcParams),
        parameter_set: field(SafeAttributeKind::ParameterSet),
    }
}

/// The unknown reason for one field: a seen-but-valueless kind
/// names the unsupported reason (fix round 3); a never-seen kind
/// on a partly-read template names the partly-read reason (fix
/// round 4), which keeps precedence over the truncation reason
/// for never-seen kinds on truncated templates. A field with a
/// state — valued, conflicting, invalidated, or
/// requested-but-never-promoted like TOKEN — carries no reason:
/// its state has its own rule.
fn unknown_reason(
    state: FieldState,
    requested: FieldState,
    truncated: bool,
    partly_read: bool,
    seen: bool,
) -> Option<&'static str> {
    if !matches!(state, FieldState::Unknown) || !matches!(requested, FieldState::Unknown) {
        return None;
    }
    if seen {
        Some(UNSUPPORTED_TEMPLATE_VALUE_REASON)
    } else if partly_read {
        Some(PARTLY_READ_TEMPLATE_REASON)
    } else if truncated {
        Some(TRUNCATED_TEMPLATE_REASON)
    } else {
        None
    }
}

/// The Edwards/Montgomery curve reason (fix round 3, ruling 1):
/// only a created object whose own template was seen carries
/// it, never the private half of a keypair and never a
/// query-only key (fix round 4). A mismatched established curve
/// names the curve reason on the established curve field only
/// (the requested curve is merely requested, never a label
/// fact); an unestablished curve names it in both blocks only
/// for a `C_CreateObject` or a public-half `C_GenerateKeyPair`
/// with a complete template and no curve seen (fix round 5:
/// unwrap, copy and pair-private templates never carry
/// `CKA_EC_PARAMS`, so their absent curve says nothing).
/// Truncation keeps precedence for unseen curves on truncated
/// templates, and the unsupported reason keeps precedence for
/// seen-but-valueless curves; matched curves on incompatible
/// classes, conflicts and non-Edwards/Montgomery types carry
/// none.
fn apply_curve_reason(
    view: &ObjectView,
    requested: &mut MetadataBlock,
    established: &mut MetadataBlock,
) {
    if view.label.is_some() || !view.creation_template_seen || view.keypair_private {
        return;
    }
    let key_type = match view.established.field(SafeAttributeKind::KeyType) {
        FieldState::Value(FieldValue::Scalar(key_type)) if key_type == 0x40 || key_type == 0x41 => {
            key_type
        }
        _ => return,
    };
    match view.established.field(SafeAttributeKind::EcParams) {
        FieldState::Value(FieldValue::Curve(curve)) => {
            let matched = matches!(
                (key_type, curve),
                (0x40, SafeCurve::Ed25519 | SafeCurve::Ed448)
                    | (0x41, SafeCurve::X25519 | SafeCurve::X448)
            );
            if !matched {
                established.ec_params.reason = Some(CURVE_UNUSABLE_REASON);
            }
        }
        FieldState::Unknown
            if view.creation_expects_curve_params
                && !view.creation_truncated
                && !view.creation_seen[field_index(SafeAttributeKind::EcParams)]
                && matches!(
                    view.requested.field(SafeAttributeKind::EcParams),
                    FieldState::Unknown
                ) =>
        {
            requested.ec_params.reason = Some(CURVE_UNUSABLE_REASON);
            established.ec_params.reason = Some(CURVE_UNUSABLE_REASON);
        }
        _ => {}
    }
}

pub(crate) fn metadata_field(
    state: FieldState,
    source: Option<FieldSource>,
    reason: Option<&'static str>,
) -> MetadataField {
    let (status, scalar, curve) = match state {
        FieldState::Unknown => ("unknown", None, None),
        FieldState::Value(FieldValue::Scalar(value)) => ("value", Some(value), None),
        FieldState::Value(FieldValue::Curve(curve)) => ("value", None, Some(curve_label(curve))),
        FieldState::Conflict(value) => ("conflict", scalar_of(value), curve_of(value)),
        FieldState::Invalidated(value) => ("invalidated", scalar_of(value), curve_of(value)),
    };
    // Keymeta §6/K5: the source rides `value` states only; every
    // other state carries null however the slot was proven.
    let source = if matches!(state, FieldState::Value(_)) {
        source.map(FieldSource::label)
    } else {
        None
    };
    MetadataField {
        status,
        scalar,
        curve,
        source,
        reason,
    }
}

fn scalar_of(value: Option<FieldValue>) -> Option<u16> {
    match value {
        Some(FieldValue::Scalar(scalar)) => Some(scalar),
        _ => None,
    }
}

fn curve_of(value: Option<FieldValue>) -> Option<&'static str> {
    match value {
        Some(FieldValue::Curve(curve)) => Some(curve_label(curve)),
        _ => None,
    }
}

fn curve_label(curve: SafeCurve) -> &'static str {
    match curve {
        SafeCurve::Secp256r1 => "secp256r1",
        SafeCurve::Secp384r1 => "secp384r1",
        SafeCurve::Secp521r1 => "secp521r1",
        // R2 new-site: Montgomery/Edwards curve names.
        SafeCurve::X25519 => "x25519",
        SafeCurve::X448 => "x448",
        SafeCurve::Ed25519 => "ed25519",
        SafeCurve::Ed448 => "ed448",
    }
}

pub(crate) fn query_label(status: QueryStatus) -> &'static str {
    match status {
        QueryStatus::NotQueried => "not_queried",
        QueryStatus::Established => "established",
        QueryStatus::Unavailable => "unavailable",
        QueryStatus::SizeOnly => "size_only",
        QueryStatus::Unsupported => "unsupported",
        QueryStatus::Malformed => "malformed",
        QueryStatus::Excluded => "excluded",
    }
}

pub(crate) fn gap_label(gap: ObjectGap) -> &'static str {
    match gap {
        ObjectGap::BootstrapUnproven => "bootstrap_unproven",
        ObjectGap::BootstrapRefused => "bootstrap_refused",
        ObjectGap::PrefixContradiction => "prefix_contradiction",
        ObjectGap::StalePrefix => "stale_prefix",
        ObjectGap::ClosedFrontier => "closed_frontier",
        ObjectGap::DuplicateCall => "duplicate_call",
        ObjectGap::DuplicateCompletion => "duplicate_completion",
        ObjectGap::StaleToken => "stale_token",
        ObjectGap::FencedCompletion => "fenced_completion",
        ObjectGap::MalformedFact => "malformed_fact",
        ObjectGap::UnsupportedFunction => "unsupported_function",
        ObjectGap::DomainEnded => "domain_ended",
        ObjectGap::ResultProtocolUnavailable => "result_protocol_unavailable",
        ObjectGap::PendingResultUnavailable => "pending_result_unavailable",
        ObjectGap::OutputUnreadable => "output_unreadable",
        ObjectGap::PairDuplicate => "pair_duplicate",
        ObjectGap::NullMechanismCancel => "null_mechanism_cancel",
        ObjectGap::SameSessionOverlap => "same_session_overlap",
        ObjectGap::SameThreadNested => crate::semantics_key_use::SAME_THREAD_NESTED_REASON,
        ObjectGap::OverlapUncertain => "overlap_uncertain",
        ObjectGap::OutputCollision => "output_collision",
        ObjectGap::StaleOrigin => "stale_origin",
        ObjectGap::DependencyBroken => "dependency_broken",
        ObjectGap::UnprovenInput => "unproven_input",
        ObjectGap::UnprovenSession => "unproven_session",
        ObjectGap::MetadataUncertain => "metadata_uncertain",
        ObjectGap::DestroyAlias => "destroy_alias",
        ObjectGap::CloseUncertain => "close_uncertain",
        ObjectGap::CloseAllUncertain => "close_all_uncertain",
        ObjectGap::LogoutUncertain => "logout_uncertain",
        ObjectGap::SessionClosed => "session_closed",
        ObjectGap::InvalidHandle => "invalid_handle",
        ObjectGap::AmbiguousOutcome => "ambiguous_outcome",
        ObjectGap::SessionContradiction => "session_contradiction",
        ObjectGap::HandleReuse => "handle_reuse",
        ObjectGap::Finalize => "finalize",
        ObjectGap::TokenReset => "token_reset",
        ObjectGap::Exec => "exec",
        ObjectGap::Fork => "fork",
        ObjectGap::Unload => "unload",
        ObjectGap::Loss => "loss",
        ObjectGap::PendingCapacity => "pending_capacity",
        ObjectGap::SessionCapacity => "session_capacity",
        ObjectGap::ObjectCapacity => "object_capacity",
        ObjectGap::InstanceCapacity => "instance_capacity",
        ObjectGap::IdExhausted => "id_exhausted",
        ObjectGap::DeviceLoss => "device_loss",
        ObjectGap::UnseenFinalize => "unseen_finalize",
        ObjectGap::InconsistentMechanism => "inconsistent_mechanism",
        ObjectGap::OutcomeLost => "outcome_lost",
        ObjectGap::UnknownDomain => "unknown_domain",
        ObjectGap::DomainPruned => "domain_pruned",
    }
}
