//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/confirm_shards.rs
//!
//! Attribution entry points over a segment proof.

use super::*;

/// Same fixed policy for serial and parallel executors. Production supplies
/// one census/owner; tests inject H and range quotas without changing rlimits.
#[allow(dead_code)] // Dormant until D3d explicitly activates this entry.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_unselected_with_segment_proof<Io, F>(
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    budget: &mut CaptureWorkBudget,
    policy: SegmentPolicy,
    owner: &ReservationOwner,
    threads: usize,
    make_io: &F,
    hook: &mut impl SegmentProof,
) -> SweepAttribution
where
    Io: ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    attribute_unselected_with_optional_proof(
        sweep,
        unavailable,
        selected,
        index,
        budget,
        policy,
        owner,
        threads,
        make_io,
        Some(hook),
        None,
        0,
        0,
    )
    .0
}

/// Kernel sweep with an optional private witness for overlay refusals
/// with no sweep route (live capture watched providers). `None` keeps
/// today's named loss; `Some` proves each refused overlay key through
/// the private session under this pass's witness budget. The window
/// (`start`, previous refused count) walks the budget over refused
/// candidates across passes; the returned count is this pass's
/// refused total, the next pass's denominator.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_unselected_with_segment_proof_with_witness<Io, F>(
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    budget: &mut CaptureWorkBudget,
    policy: SegmentPolicy,
    owner: &ReservationOwner,
    threads: usize,
    make_io: &F,
    hook: &mut impl SegmentProof,
    pins: &PinnedObjects,
    witness: &mut dyn SweepWitness,
    window_start: u64,
    window_denominator: usize,
) -> (SweepAttribution, usize)
where
    Io: ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    attribute_unselected_with_optional_proof(
        sweep,
        unavailable,
        selected,
        index,
        budget,
        policy,
        owner,
        threads,
        make_io,
        Some(hook),
        Some((pins, witness)),
        window_start,
        window_denominator,
    )
}

/// Failed-install sweep for a pass whose anchors never installed
/// because every anchor is capture-watched: no sweep kernel run
/// exists, so the refused hook marks exactly the overlay ranges (no
/// manufactured kernel proofs) and the private witness proves them;
/// non-overlay ranges read from userspace exactly like the plain
/// path. Production and the privileged sweep cell share this
/// function, so the tested route cannot drift from the shipped one.
/// The returned count is this pass's refused total, the next pass's
/// window denominator.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_unselected_capture_excluded_with_witness<Io, F>(
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    budget: &mut CaptureWorkBudget,
    policy: SegmentPolicy,
    owner: &ReservationOwner,
    threads: usize,
    make_io: &F,
    pins: &PinnedObjects,
    witness: &mut dyn SweepWitness,
    window_start: u64,
    window_denominator: usize,
) -> (SweepAttribution, usize)
where
    Io: ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    let mut hook = crate::discovery::kernel_identity::AnchorRefusedHook::new(index);
    attribute_unselected_with_segment_proof_with_witness(
        sweep,
        unavailable,
        selected,
        index,
        budget,
        policy,
        owner,
        threads,
        make_io,
        &mut hook,
        pins,
        witness,
        window_start,
        window_denominator,
    )
}

/// Failed-install sweep dispatch: a pass whose anchors never installed
/// because every anchor is capture-watched proves its refused overlay
/// keys through the private witness session (no sweep kernel run
/// exists); any other failed install reads from userspace exactly like
/// the plain path. The returned count is this pass's refused total on
/// the witness route (`None` on the plain route, which runs no
/// witness), the next pass's window denominator.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_failed_install_sweep<Io, F>(
    capture_excluded: bool,
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    budget: &mut CaptureWorkBudget,
    policy: SegmentPolicy,
    owner: &ReservationOwner,
    threads: usize,
    make_io: &F,
    pins: &PinnedObjects,
    witness: &mut dyn SweepWitness,
    window_start: u64,
    window_denominator: usize,
) -> (SweepAttribution, Option<usize>)
where
    Io: ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    if capture_excluded {
        // Every anchor is capture-watched: no sweep kernel run exists,
        // but the refused overlay keys still prove through the private
        // witness session (the refused hook manufactures no kernel
        // proofs; non-overlay ranges read from userspace exactly as on
        // the plain route below).
        let (out, refused) = attribute_unselected_capture_excluded_with_witness(
            sweep,
            unavailable,
            selected,
            index,
            budget,
            policy,
            owner,
            threads,
            make_io,
            pins,
            witness,
            window_start,
            window_denominator,
        );
        (out, Some(refused))
    } else {
        (
            attribute_unselected_with_policy(
                sweep,
                unavailable,
                selected,
                index,
                budget,
                policy,
                owner,
                threads,
                make_io,
            ),
            None,
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_unselected_with_policy<Io, F>(
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    budget: &mut CaptureWorkBudget,
    policy: SegmentPolicy,
    owner: &ReservationOwner,
    threads: usize,
    make_io: &F,
) -> SweepAttribution
where
    Io: ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    attribute_unselected_with_optional_proof(
        sweep,
        unavailable,
        selected,
        index,
        budget,
        policy,
        owner,
        threads,
        make_io,
        None,
        None,
        0,
        0,
    )
    .0
}
