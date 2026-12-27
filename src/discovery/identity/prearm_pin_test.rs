//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use scopekit_identity::file::change::pin_of;
use std::cell::Cell;

thread_local! {
    static INJECT_CHANGE: Cell<InjectedChange> = const { Cell::new(InjectedChange::None) };
    static PAD_MOUNTINFO: Cell<Option<(u32, usize)>> = const { Cell::new(None) };
    static PAD_OVERLAY_MAPS: Cell<Option<(u32, usize)>> = const { Cell::new(None) };
    static LAST_OVERLAY_PROBE: Cell<
        Option<(Option<scopekit_procfs::maps::ObjectKey>, u64)>,
    > = const { Cell::new(None) };
}

/// How the next pinned file changes while it is read.
#[derive(Clone, Copy, Default)]
pub(crate) enum InjectedChange {
    #[default]
    None,
    OneReading,
    EveryReading,
}

/// The next pinned file is touched during its first reading only.
pub fn inject_file_change_once() {
    INJECT_CHANGE.with(|it| it.set(InjectedChange::OneReading));
}

/// The next pinned file is touched during every reading of it.
pub fn inject_file_change_at_every_reading() {
    INJECT_CHANGE.with(|it| it.set(InjectedChange::EveryReading));
}

pub(crate) fn take_injected_file_change() -> InjectedChange {
    INJECT_CHANGE.with(Cell::take)
}

/// Called inside one reading of `file`: moves its change time, if asked to.
pub(crate) fn change_while_read(file: &std::fs::File, injected: &mut InjectedChange) {
    match *injected {
        InjectedChange::None => return,
        InjectedChange::OneReading => *injected = InjectedChange::None,
        InjectedChange::EveryReading => {}
    }
    let before = pin_of(file).expect("the pinned file is open");
    let mtime = file.metadata().and_then(|md| md.modified()).expect("mtime");
    // A change within one step of the coarse clock keeps the change time.
    while pin_of(file).expect("the pinned file is open") == before {
        file.set_modified(mtime + std::time::Duration::from_secs(2))
            .expect("the test owns its file");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// Appends `append_bytes` of synthetic high-mount-ID rows to
/// each of the next `reads` observer mount-table reads,
/// preserving the real prefix byte-identical so mount
/// resolution is unchanged. The chained bytes stream through
/// the real reader, budget and identity path without touching
/// the host mounts.
pub fn inject_mountinfo_append_for_reads(reads: u32, append_bytes: usize) {
    PAD_MOUNTINFO.with(|slot| slot.set(Some((reads, append_bytes))));
}

pub(crate) fn take_mountinfo_append() -> Option<usize> {
    PAD_MOUNTINFO.with(|slot| match slot.get() {
        Some((remaining, append)) if remaining > 0 => {
            slot.set(if remaining == 1 {
                None
            } else {
                Some((remaining - 1, append))
            });
            Some(append)
        }
        _ => None,
    })
}

/// Runs the pin-time self-mapping proof down the overlay branch
/// with `padding_bytes` of synthetic maps lines chained in front
/// of the real maps on each of the next `pins` pin-time probes.
/// Only the branch selection and the padding are scripted: the
/// mmap, the production bounded reader, the parse and every
/// budget charge are the production path.
pub fn inject_overlay_maps_padding_for_pins(pins: u32, padding_bytes: usize) {
    PAD_OVERLAY_MAPS.with(|slot| slot.set(Some((pins, padding_bytes))));
}

pub(crate) fn take_overlay_maps_padding() -> Option<usize> {
    PAD_OVERLAY_MAPS.with(|slot| match slot.get() {
        Some((remaining, padding)) if remaining > 0 => {
            slot.set(if remaining == 1 {
                None
            } else {
                Some((remaining - 1, padding))
            });
            Some(padding)
        }
        _ => None,
    })
}

/// Whether a padded overlay probe is still armed: tests assert
/// this is false at the end, so an unconsumed arm fails loudly
/// instead of leaking into another test on the same thread.
pub fn overlay_maps_padding_armed_for_test() -> bool {
    PAD_OVERLAY_MAPS.with(|slot| slot.get().is_some())
}

pub(crate) fn record_overlay_probe_answer(
    answer: Option<scopekit_procfs::maps::ObjectKey>,
    consumed_bytes: u64,
) {
    LAST_OVERLAY_PROBE.with(|slot| slot.set(Some((answer, consumed_bytes))));
}

/// The padded probe's kernel-rendered answer and the bytes the
/// production reader consumed for it, or `None` when no padded
/// probe ran. Tests assert the filed entry matches the answer
/// and the consumed bytes crossed the asserted boundary, proving
/// the padding was really in the proof's path.
pub fn take_last_overlay_probe_for_test() -> Option<(Option<scopekit_procfs::maps::ObjectKey>, u64)>
{
    LAST_OVERLAY_PROBE.with(|slot| slot.replace(None))
}
