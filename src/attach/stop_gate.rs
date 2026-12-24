//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Userspace side of the Detailed STOP_GATE map: metadata validation plus
//! the `Session`-owned mmap of its single cell.

use super::{MappedWords, map_metadata, validate_map_metadata};
use crate::attach::bpf_sys::BPF_F_MMAPABLE;
use crate::bpf_maps::Ebpf;
use crate::bpf_maps::map_key;
use anyhow::{Context as _, Result, bail};
use aya::maps::{Map, MapData, MapType};
use p11scope_ebpf_common::{STOP_GATE_COUNT_MASK, STOP_GATE_STOP};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::sync::atomic::{AtomicU64, Ordering};

/// Borrow the Detailed STOP_GATE map's data, refusing any other variant.
fn stop_gate_map_data(ebpf: &Ebpf) -> Result<&MapData> {
    let map = ebpf.map(map_key!("STOP_GATE")).context("STOP_GATE map")?;
    match map {
        Map::Array(data) => Ok(data),
        other => bail!("refusing unexpected STOP_GATE runtime map variant {other:?}"),
    }
}

/// Require the Detailed STOP_GATE map: `Array<u64>` with one entry and
/// exactly `BPF_F_MMAPABLE`.
pub(crate) fn validate_stop_gate(ebpf: &Ebpf) -> Result<()> {
    validate_map_metadata(
        "STOP_GATE",
        stop_gate_map_data(ebpf)?,
        map_metadata(MapType::Array, 4, 8, 1, BPF_F_MMAPABLE),
    )
}

/// First-stop state (packet 6.13 round-3, re-audit finding 2): "no stop
/// requested" and "stop requested but its instant is unknown" are distinct.
/// A clock failure at the first request latches `Unknown` once — a later
/// request or loop-end sample must never backfill it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstStop {
    NotRequested,
    Unknown,
    Known(u64),
}

/// Raw `first_stop` encoding of [`FirstStop::Unknown`]: unreachable from
/// `CLOCK_MONOTONIC` (2^64-1ns ≈ 585 years), reserved so the unknown case
/// latches once in the same atomic as the known instant. Zero stays "none";
/// known instants clamp below the sentinel.
const FIRST_STOP_UNKNOWN: u64 = u64::MAX;

/// Proof that no hook can run any more ([`StopGate::hooks_quiet`]). Every
/// program that can use a pause authorization runs inside the gate.
#[derive(Debug)]
pub(crate) struct HooksQuiet(());

impl HooksQuiet {
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self(())
    }
}

/// The STOP_GATE cell, owned by the `Session` for its lifetime.
pub(crate) struct StopGate {
    cell: MappedWords,
    /// First stop-request state (packet 6.13 round-2, F3): latched once at
    /// the first effective STOP, never overwritten, so terminal watch
    /// bounds use the earliest stop instead of a later publication read.
    /// Raw [`FirstStop`] encoding: 0 none, `FIRST_STOP_UNKNOWN` unknown.
    first_stop: AtomicU64,
}

impl StopGate {
    /// Map the cell of this session's gate.
    pub(crate) fn open(ebpf: &Ebpf) -> Result<StopGate> {
        Self::from_map_fd(stop_gate_map_data(ebpf)?.fd().as_fd())
    }

    /// Map the gate cell and require its initial value 0.
    pub(crate) fn from_map_fd(fd: BorrowedFd<'_>) -> Result<StopGate> {
        Ok(StopGate {
            cell: MappedWords::from_map_fd(fd, 1, "STOP_GATE")?,
            first_stop: AtomicU64::new(0),
        })
    }

    /// Publish the stop request: set the stop bit, keep the count. The
    /// first call also latches its `CLOCK_MONOTONIC` instant (read before
    /// the bit is set, so the stamp is at or before the effective stop),
    /// or `Unknown` when the clock read fails; later calls never move it.
    pub(crate) fn request_stop(&self) {
        self.request_stop_with(super::monotonic_ns());
    }

    /// [`request_stop`] with an injected clock reading, so tests can script
    /// a failed first read. Production always passes the live clock. Both
    /// outcomes latch once: a failed read records `Unknown`, never a
    /// later request's instant.
    pub(crate) fn request_stop_with(&self, now: Option<u64>) {
        let stamped = match now {
            Some(ns) => ns.clamp(1, FIRST_STOP_UNKNOWN - 1),
            None => FIRST_STOP_UNKNOWN,
        };
        let _ = self
            .first_stop
            .compare_exchange(0, stamped, Ordering::SeqCst, Ordering::SeqCst);
        self.word().fetch_or(STOP_GATE_STOP, Ordering::SeqCst);
    }

    /// The first stop-request state: nothing requested yet, requested with
    /// an unknown instant, or the latched known instant.
    pub(crate) fn first_stop(&self) -> FirstStop {
        match self.first_stop.load(Ordering::SeqCst) {
            0 => FirstStop::NotRequested,
            FIRST_STOP_UNKNOWN => FirstStop::Unknown,
            ns => FirstStop::Known(ns),
        }
    }

    pub(crate) fn stop_requested(&self) -> bool {
        self.word().load(Ordering::SeqCst) & STOP_GATE_STOP != 0
    }

    /// True only when the stop bit is set and no body is admitted.
    pub(crate) fn quiescent(&self) -> bool {
        self.word()
            .compare_exchange(
                STOP_GATE_STOP,
                STOP_GATE_STOP,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    /// The proof that no hook body runs or can start any more: the stop is
    /// published and no body is admitted, or every body that may have read
    /// the gate before the stop has finished. `None` before the stop, or
    /// when neither can be shown.
    pub(crate) fn hooks_quiet(&self) -> Option<HooksQuiet> {
        (self.stop_requested() && (self.quiescent() || super::member_stop::rcu_grace_period()))
            .then_some(HooksQuiet(()))
    }

    /// Bodies currently inside a guarded region.
    pub(crate) fn in_flight(&self) -> u64 {
        self.word().load(Ordering::SeqCst) & STOP_GATE_COUNT_MASK
    }

    fn word(&self) -> &AtomicU64 {
        self.cell.word(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn test_gate() -> StopGate {
        StopGate {
            cell: MappedWords::anonymous(1),
            first_stop: AtomicU64::new(0),
        }
    }

    #[test]
    fn pid_continuity_stop_bit_refuses_with_bodies_in_flight() {
        let gate = test_gate();
        gate.word().store(3, Ordering::SeqCst);
        assert!(!gate.stop_requested());
        assert_eq!(gate.first_stop(), FirstStop::NotRequested);
        gate.request_stop();
        assert_eq!(gate.in_flight(), 3);
        assert!(!gate.quiescent());
        assert!(
            gate.stop_requested(),
            "STOP must refuse before admitted bodies become quiescent"
        );
        // The first stop latches its instant; a later request never moves it.
        let FirstStop::Known(first) = gate.first_stop() else {
            panic!("the stop latches its instant");
        };
        assert!(first > 0);
        std::thread::sleep(std::time::Duration::from_millis(2));
        gate.request_stop();
        assert_eq!(gate.first_stop(), FirstStop::Known(first));
    }

    #[test]
    fn first_stop_failure_then_success_stays_unknown() {
        // Packet 6.13 round-3 (re-audit finding 2): a failed clock read at
        // the first request latches "stop requested, instant unknown" once —
        // a later request with a working clock must not backfill it.
        let gate = test_gate();
        assert_eq!(gate.first_stop(), FirstStop::NotRequested);
        gate.request_stop_with(None);
        assert!(gate.stop_requested());
        assert_eq!(gate.first_stop(), FirstStop::Unknown);
        gate.request_stop_with(Some(5000));
        assert_eq!(gate.first_stop(), FirstStop::Unknown);
    }

    #[test]
    fn first_stop_known_instant_latches_once() {
        // Healthy twin: the first known instant latches; later requests —
        // known or clock-failed — never move it.
        let gate = test_gate();
        gate.request_stop_with(Some(1000));
        assert_eq!(gate.first_stop(), FirstStop::Known(1000));
        gate.request_stop_with(Some(5000));
        assert_eq!(gate.first_stop(), FirstStop::Known(1000));
        gate.request_stop_with(None);
        assert_eq!(gate.first_stop(), FirstStop::Known(1000));
    }
}
