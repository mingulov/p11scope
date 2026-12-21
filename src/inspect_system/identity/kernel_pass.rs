//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system/identity.rs

use super::*;

/// What this pass's attribution may attempt.
pub(in crate::inspect_system) enum PassAttempt {
    Userspace,
    Kernel { threshold: Option<usize> },
}

/// Decide under the capture lock whether this pass attempts kernel
/// proof. Cheap checks (numbering/BTF) run here for auto's first
/// proof; session loads happen after the lock is dropped. No-request
/// passes add zero: they neither load nor record fallback.
pub(in crate::inspect_system) fn decide_pass_attempt(
    shared: &IdentityShared,
    has_proof: bool,
) -> PassAttempt {
    let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
    match shared.selection {
        crate::cli::IdentityBackendSelection::Userspace => PassAttempt::Userspace,
        crate::cli::IdentityBackendSelection::Kernel if !has_proof => PassAttempt::Userspace,
        crate::cli::IdentityBackendSelection::Kernel => PassAttempt::Kernel { threshold: None },
        crate::cli::IdentityBackendSelection::Auto if !has_proof => PassAttempt::Userspace,
        crate::cli::IdentityBackendSelection::Auto if shared.auto_ineligible => {
            PassAttempt::Userspace
        }
        crate::cli::IdentityBackendSelection::Auto => {
            match shared.checks.numbering() {
                IdentityNumbering::Agree => {}
                IdentityNumbering::Mismatch => {
                    shared.auto_ineligible = true;
                    shared.note_selection_fallback(IdentityUnavailable::NumberingMismatch);
                    return PassAttempt::Userspace;
                }
                IdentityNumbering::Unknown => {
                    shared.auto_ineligible = true;
                    shared.note_selection_fallback(IdentityUnavailable::NumberingUnknown);
                    return PassAttempt::Userspace;
                }
            }
            match shared.checks.btf() {
                IdentityBtf::Ok => {}
                IdentityBtf::FixMissing => {
                    shared.auto_ineligible = true;
                    shared.note_selection_fallback(IdentityUnavailable::KernelFixMissing);
                    return PassAttempt::Userspace;
                }
                IdentityBtf::NoTaskIterPidfd => {
                    shared.auto_ineligible = true;
                    shared.note_selection_fallback(IdentityUnavailable::NoTaskIterPidfd);
                    return PassAttempt::Userspace;
                }
                IdentityBtf::NoBtf => {
                    shared.auto_ineligible = true;
                    shared.note_selection_fallback(IdentityUnavailable::NoBtf);
                    return PassAttempt::Userspace;
                }
            }
            let threshold = shared.threshold;
            PassAttempt::Kernel { threshold }
        }
    }
}

/// Whether a userspace-mechanics pass proves its refused overlay keys
/// through the private witness session: the selection allows BPF, the
/// sweep planned proof, but this pass runs no kernel run (auto fell
/// back: a nested observer's numbering mismatch, missing BTF). A
/// userspace attempt under auto with proof demand is exactly that
/// shape — an eligible auto pass would attempt the kernel run.
/// Explicit userspace never loads BPF; kernel passes already prove
/// through their own run; without proof demand nothing loads.
pub(in crate::inspect_system) fn no_route_userspace_witness(
    explicit_userspace: bool,
    has_proof: bool,
    attempt: &PassAttempt,
) -> bool {
    has_proof && !explicit_userspace && matches!(attempt, PassAttempt::Userspace)
}

/// One pass's exclusive session takeout: the capture-owned session plus
/// the generation this pass installs under. The pass returns the session
/// to the shared state when it ends; the generation is spent whether the
/// install succeeds or not.
pub(in crate::inspect_system) struct SessionTakeout {
    pub(in crate::inspect_system) session: crate::discovery::kernel_identity::IdentitySession,
    pub(in crate::inspect_system) generation: u64,
}

/// Whether the measured setup headroom covers the session setup/probe
/// peak. A failed census refuses: lazy init never opens handles it did
/// not reserve.
pub(in crate::inspect_system) fn session_setup_admitted(headroom: Result<usize, String>) -> bool {
    headroom.is_ok_and(|headroom| headroom >= crate::attach::identity_iter::SESSION_SETUP_PEAK_FDS)
}

/// Record a sticky session-setup failure (refused reservation or failed
/// creation) with its first finite reason: auto's first failure is
/// failed selection (userspace, sticky); a later one keeps `kernel` as
/// a runtime fallback.
pub(in crate::inspect_system) fn note_session_failure(
    shared: &mut IdentityRunShared,
    reason: IdentityUnavailable,
) {
    let selection = shared.selection;
    match selection {
        crate::cli::IdentityBackendSelection::Auto
            if shared.backend == IdentityBackend::Userspace =>
        {
            shared.auto_ineligible = true;
            shared.note_selection_fallback(reason);
        }
        _ => shared.note_selection_fallback(reason),
    }
}

/// Take this pass's kernel session from the capture-owned state: reuse
/// the live session when one is held, otherwise attempt the single
/// capture-level session creation. A failed creation is sticky with its
/// first finite reason (no per-pass re-probe); the caller installs exactly
/// one anchor pass under the takeout generation and returns the session
/// afterwards, so sticky status and counters survive across passes. The
/// generation is spent whether the install succeeds or not; before
/// generation exhaustion the object is retired and reloaded once rather
/// than wrapping into a parser-accepted old generation.
pub(in crate::inspect_system) fn take_session_for_pass(
    shared: &IdentityShared,
) -> Option<SessionTakeout> {
    let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
    if shared.next_generation >= u64::from(u32::MAX) {
        // Practically unreachable (one generation per pass): retire the
        // object before exhaustion; the creation below reloads it and the
        // counter restarts at 1.
        shared.session = None;
        shared.next_generation = 1;
    }
    let session = match shared.session.take() {
        Some(session) => session,
        None if shared.session_failed => return None,
        None => {
            // Reserve the setup/probe FD peak before opening anything.
            // A refused reservation is sticky with the finite reason,
            // like a failed creation — but nothing was loaded.
            if !session_setup_admitted(shared.checks.setup_headroom()) {
                shared.session_failed = true;
                note_session_failure(&mut shared, IdentityUnavailable::FdHeadroom);
                return None;
            }
            // The trait object cannot be cloned; create the session while
            // holding the lock (jobs run sequentially, the service tick
            // never takes it). Mark the load attempt first.
            shared.loaded = true;
            match shared.checks.create_session() {
                Ok(session) => session,
                Err(reason) => {
                    shared.session_failed = true;
                    note_session_failure(&mut shared, reason);
                    return None;
                }
            }
        }
    };
    let generation = shared.next_generation;
    shared.next_generation = shared.next_generation.saturating_add(1);
    Some(SessionTakeout {
        session,
        generation,
    })
}

/// Apply this pass's kernel fallback to the capture disclosure: the
/// session ledger's first reason (chronologically first across batch and
/// within-batch fallbacks) wins, then the batch wrapper's first
/// batch-level reason; an existing capture reason still wins over both.
pub(in crate::inspect_system) fn apply_kernel_fallback(
    shared: &mut IdentityRunShared,
    observed: Option<crate::discovery::kernel_identity::KernelFallbackReason>,
    ledger_first: Option<crate::discovery::kernel_identity::KernelFallbackReason>,
) {
    if let Some(reason) = ledger_first {
        shared.note_fallback(&runtime_fallback_label(reason));
    }
    if let Some(reason) = observed {
        shared.note_fallback(&runtime_fallback_label(reason));
    }
}

pub(in crate::inspect_system) fn note_anchor_setup_fallback(
    shared: &mut IdentityRunShared,
    capture_excluded: bool,
) {
    if !capture_excluded
        && shared.selection == crate::cli::IdentityBackendSelection::Auto
        && shared.backend == IdentityBackend::Userspace
    {
        shared.auto_ineligible = true;
    }
    shared.note_fallback("anchor_not_installed");
}

/// Run this pass's sweep attribution on the capture-owned kernel session,
/// falling back to userspace within the same pins on any setup failure.
/// The pass installs fresh anchors under its takeout generation and always
/// returns the session, so sticky status and counters survive across
/// passes. Forced kernel bypasses the cost threshold only (`threshold:
/// None`); resource and run caps still apply inside the proof. The
/// takeout is created before the census (see the caller), so a missing
/// one here is an already-recorded setup failure, never a fresh attempt.
#[allow(clippy::too_many_arguments)]
pub(in crate::inspect_system) fn attribute_pass_with_kernel(
    shared: &IdentityShared,
    takeout: Option<SessionTakeout>,
    collection: &mut Collection,
    bound: &Bound,
    custody: ExaminedCustody,
    segment_policy: SegmentPolicy,
    reservations: &ReservationOwner,
    shards: usize,
    pools: ProofPools<'_>,
    threshold: Option<usize>,
) -> Option<Attributed> {
    // The witness budget covers a different candidate window each
    // kernel pass, so callers past the per-pass budget still prove
    // within a few passes instead of starving every pass. The pass
    // advances the window by the queries it actually spends and
    // reports its refused count as the next denominator.
    let (window_start, window_denominator) = {
        let shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
        shared.witness_window()
    };
    let Some(takeout) = takeout else {
        let out = attribute_sweep_with(
            collection,
            bound,
            &bound.aggregate,
            |sweep, unavailable, selected, index, budget| {
                crate::discovery::confirm_shards::attribute_unselected_with_policy(
                    sweep,
                    unavailable,
                    selected,
                    index,
                    budget,
                    segment_policy,
                    reservations,
                    shards,
                    &|| OsConfirmIo::with_pools(pools),
                )
            },
        );
        // No witness runs on the plain path: the window stays.
        {
            let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
            shared.advance_witness_rotation(0, None);
        }
        return out;
    };
    let mut session = takeout.session;
    let generation = takeout.generation;
    // Admitted anchors: the aggregate's proven sweep keys; examined
    // anchors ride in custody. Held files only, never a pathname.
    let admitted: Vec<(ObjectKey, PinnedObjectId)> =
        bound.aggregate.sweep_match_keys().into_iter().collect();
    let pass = crate::discovery::kernel_identity::AnchorPass::prepare_excluding(
        &bound.aggregate,
        admitted,
        custody,
        collection.budget.kernel_anchor_exclusions(),
    );
    let capture_excluded = pass.only_capture_excluded();
    let install_deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    // The install borrows the session exclusively; its scope ends before
    // the common tail below touches the session again. `Some` carries the
    // proof outcome out (dropping the install rolls this pass's ledger —
    // batch and within-batch fallbacks — into the session totals);
    // `None` is a failed install, whose spent generation is never reused.
    let proved = {
        let installed = session
            .install_anchors(pass, generation, install_deadline)
            .ok();
        if let Some(mut installed) = installed {
            let probe_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let mut probe = crate::discovery::kernel_identity::KernelMemberProbe::new(
                &mut installed,
                OsConfirmIo::with_pools(pools),
                probe_deadline,
            );
            if let Some(threshold) = threshold {
                probe = probe.with_auto_threshold(threshold);
            }
            let (attributed, observed, witness_spent, witness_refused) =
                attribute_sweep_with_kernel(
                    collection,
                    bound,
                    segment_policy,
                    reservations,
                    shards,
                    &|| OsConfirmIo::with_pools(pools),
                    &mut probe,
                    window_start,
                    window_denominator,
                );
            drop(probe);
            drop(installed);
            Some((attributed, observed, witness_spent, witness_refused))
        } else {
            None
        }
    };
    let (out, spent, refused) = match proved {
        Some((attributed, observed, witness_spent, witness_refused)) => {
            // A fully proved pass adds zero to the totals.
            let ledger_first = session.fallback_totals().first_reason;
            {
                let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
                if shared.backend == IdentityBackend::Userspace
                    && shared.selection == crate::cli::IdentityBackendSelection::Auto
                {
                    shared.backend = IdentityBackend::Kernel;
                }
                apply_kernel_fallback(&mut shared, observed, ledger_first);
                // Always return the session: later passes install on it and
                // its sticky status and counters persist across the capture.
                shared.session = Some(session);
            }
            let out = match attributed {
                Some(attributed) => Some(attributed),
                None => {
                    // Kernel expectations failed to install: same-pin
                    // userspace fallback with a finite reason.
                    {
                        let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
                        shared.note_fallback("anchor_not_installed");
                    }
                    attribute_sweep_with(
                        collection,
                        bound,
                        &bound.aggregate,
                        |sweep, unavailable, selected, index, budget| {
                            crate::discovery::confirm_shards::attribute_unselected_with_policy(
                                sweep,
                                unavailable,
                                selected,
                                index,
                                budget,
                                segment_policy,
                                reservations,
                                shards,
                                &|| OsConfirmIo::with_pools(pools),
                            )
                        },
                    )
                }
            };
            (out, witness_spent, witness_refused)
        }
        None => {
            // The install failed but the session stays valid: return it
            // for later passes with the finite reason recorded.
            {
                let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
                note_anchor_setup_fallback(&mut shared, capture_excluded);
                shared.session = Some(session);
            }
            let mut capture_excluded_window = (0u32, None);
            let out = attribute_sweep_with(
                collection,
                bound,
                &bound.aggregate,
                |sweep, unavailable, selected, index, budget| {
                    let mut witness = crate::discovery::overlay_witness::KernelSweepWitness::new();
                    let (out, refused) =
                        crate::discovery::confirm_shards::attribute_failed_install_sweep(
                            capture_excluded,
                            sweep,
                            unavailable,
                            selected,
                            index,
                            budget,
                            segment_policy,
                            reservations,
                            shards,
                            &|| OsConfirmIo::with_pools(pools),
                            &bound.aggregate,
                            &mut witness,
                            window_start,
                            window_denominator,
                        );
                    capture_excluded_window = (witness.used(), refused);
                    out
                },
            );
            let (spent, refused) = capture_excluded_window;
            (out, spent, refused)
        }
    };
    {
        let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
        shared.advance_witness_rotation(spent, refused);
    }
    out
}

/// Kernel sweep attribution: the [`attribute_sweep_with`] prefix
/// (index, selection, refused filtering) plus kernel slot
/// expectations and the segment-proof hook. Setup failures return
/// `None` so the caller runs the same-pin userspace fallback. The
/// last returns are the witness queries this sweep spent and its
/// refused total (`None` when no sweep ran), so the caller can
/// advance the pass-wide window past them.
#[allow(clippy::too_many_arguments)]
pub(in crate::inspect_system) fn attribute_sweep_with_kernel<Io, F>(
    collection: &mut Collection,
    bound: &Bound,
    policy: SegmentPolicy,
    owner: &ReservationOwner,
    threads: usize,
    make_io: &F,
    probe: &mut crate::discovery::kernel_identity::KernelMemberProbe<'_, '_, '_, Io>,
    window_start: u64,
    window_denominator: usize,
) -> (
    Option<Attributed>,
    Option<crate::discovery::kernel_identity::KernelFallbackReason>,
    u32,
    Option<usize>,
)
where
    Io: crate::discovery::confirm_shards::ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    if !collection.cap_hit {
        return (None, None, 0, None);
    }
    let (mut index, selected, refused) = sweep_proof_prefix(collection, bound, &bound.aggregate);
    progress!(
        "p11scope: attributing {} unselected processes by maps identity...",
        collection.sweep.len().saturating_sub(selected.len())
    );
    if probe.install_expectations(&mut index).is_err() {
        return (None, None, 0, None);
    }
    let mut observing = FallbackObservingProof {
        inner: probe.segment_proof(),
        first_fallback: std::cell::Cell::new(None),
    };
    // K1-R2: watched overlay keys with no sweep route (live capture
    // attach-set exclusions) prove via the private witness session
    // under the D-P1 per-pass budget; exhaustion keeps the named loss.
    let mut witness = crate::discovery::overlay_witness::KernelSweepWitness::new();
    let (mut attribution, refused_total) =
        crate::discovery::confirm_shards::attribute_unselected_with_segment_proof_with_witness(
            &collection.sweep,
            &collection.sweep_unavailable,
            &selected,
            &index,
            &mut collection.budget,
            policy,
            owner,
            threads,
            make_io,
            &mut observing,
            &bound.aggregate,
            &mut witness,
            window_start,
            window_denominator,
        );
    let changed = retain_unchanged(&mut attribution, &bound.aggregate);
    let observed = observing.observed();
    let spent = witness.used();
    (
        Some(Attributed {
            attribution,
            refused,
            changed,
        }),
        observed,
        spent,
        Some(refused_total),
    )
}
