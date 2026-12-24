// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// One native drive spans mapping and the exec: run_classic gates the
/// coordinator when the drive ends, so a second drive's passes would
/// refuse while its counter never advances. The binder mints the
/// successor only when a single domain sees gen 0's bound image, the
/// EXEC record and gen 1's later-image row, in that order: rows first
/// read after the EXEC record drains refuse against the pre-exec
/// incarnation, so gen 0's probe must be read and settled before the
/// exec. go_e opens once pass 1 has admitted E; the exec gate opens
/// at pass 8, several passes after gen 0's rows bind; trig_e opens
/// once gen 1 readies (its probe proves the later image). Passes take
/// seconds next to the fixture's milliseconds, so the schedule has
/// wide margins; the post-drive ensures check the mapping, the mint
/// and the successor's mapped edge.
pub(super) fn drive_until_exec_successor(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    process_e: &LedgerProcess,
    go_e: &Path,
    exec_e: &Path,
    trig_e: &Path,
) -> Result<()> {
    let e_out = process_e.out.clone();
    let mut go_written = false;
    let mut exec_written = false;
    let mut trig_written = false;
    drive_native_passes_until(coordinator, &mut |passes| {
        if !go_written && passes >= 2 {
            std::fs::write(go_e, b"")?;
            go_written = true;
        }
        if !exec_written && passes >= 8 {
            std::fs::write(exec_e, b"")?;
            exec_written = true;
        }
        let text = std::fs::read_to_string(&e_out).unwrap_or_default();
        let readys = text
            .lines()
            .filter(|line| line.starts_with("READY "))
            .count();
        if !trig_written && readys >= 2 {
            std::fs::write(trig_e, b"")?;
            trig_written = true;
        }
        let exec = text.lines().any(|line| line.starts_with("EXEC "));
        let gen0 = text.lines().any(|line| line.starts_with("GEN0DONE "));
        let trig_done = text.lines().any(|line| line.starts_with("TRIGDONE "));
        eprintln!(
            "JOINT_R16 r16b-exec pass={passes} readys={readys} exec={} gen0={} trig={} trigdone={} xgate={}",
            u8::from(exec),
            u8::from(gen0),
            u8::from(trig_written),
            u8::from(trig_done),
            u8::from(exec_written),
        );
        Ok(passes >= 16)
    })?;
    Ok(())
}

/// Drain to the post-DONE producer watermark before reading the
/// checkpoint: each transaction delivers at most one H0 quantum, so
/// under a fork flood fixture calls buried behind ambient records
/// surface only after several transactions. Every record below the
/// watermark was committed before DONE (so every fixture call is
/// among them), and a logical consumer at or past the watermark has
/// consumed them into the same transaction's finalize. Records that
/// arrive after DONE are deliberately not chased: the system-wide
/// ring has no quiet point under steady ambient churn, and demanding
/// `producer == consumer` here failed every transaction even with an
/// empty fixture backlog. The bound (15 transactions cover a
/// ~15k-record backlog; the heaviest observed flood needed 8) fails
/// loudly, never passes partial. Quiet runs pay nothing: the first
/// transaction already reaches the watermark.
pub(super) fn drain_to_watermark(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    target_producer: u64,
) -> Result<u64> {
    let polls = std::cell::Cell::new(0u64);
    let txns = crate::events::drive_until_idle(15, || {
        let tag = if polls.get() == 0 {
            "r16b-q2"
        } else {
            "r16b-q2drain"
        };
        let taken = service_to_published(lane, coordinator, false, tag)?;
        polls.set(polls.get() + taken);
        Ok::<bool, anyhow::Error>(
            lane.events_drain_reached_for_test(target_producer)
                .is_some_and(|reached| reached),
        )
    })?;
    let Some(txns) = txns else {
        bail!(
            "r16b-q2: EVENTS backlog never reached the post-DONE watermark \
             {target_producer} within 15 transactions (collected {:?})",
            lane.semantic_stop_call_counts()
        );
    };
    eprintln!(
        "JOINT_R16 r16b-q2 drained txns={txns} polls={} watermark={target_producer}",
        polls.get()
    );
    Ok(polls.get())
}
