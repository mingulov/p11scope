//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

use super::*;

/// Live-counter replacement refusal: writers were active, so the cell is untouched.
#[derive(Debug, PartialEq, Eq)]
pub enum CounterError {
    WritersActive { in_flight: u64 },
}

impl CounterError {
    pub fn in_flight(&self) -> u64 {
        match self {
            Self::WritersActive { in_flight } => *in_flight,
        }
    }
}

impl std::fmt::Display for CounterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WritersActive { in_flight } => write!(
                f,
                "live counter replace refused: {in_flight} writers in flight"
            ),
        }
    }
}

impl std::error::Error for CounterError {}

/// Live-writer fence for one counter cell. Writers hold a read guard across
/// their increment; replacement takes the write lock, so a successful swap
/// observes every increment sequenced before it and no increment is lost.
pub struct WriterSet {
    pub(super) lock: RwLock<()>,
    pub(super) in_flight: AtomicU64,
}

/// RAII live-writer guard. Dropping it ends the writer's critical section.
pub struct WriterGuard<'a> {
    pub(super) _guard: RwLockReadGuard<'a, ()>,
    pub(super) in_flight: &'a AtomicU64,
}

impl Drop for WriterGuard<'_> {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

impl WriterSet {
    pub fn new() -> Self {
        Self {
            lock: RwLock::new(()),
            in_flight: AtomicU64::new(0),
        }
    }

    pub fn hold(&self) -> WriterGuard<'_> {
        let guard = self.lock.read().expect("writer set lock");
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        WriterGuard {
            _guard: guard,
            in_flight: &self.in_flight,
        }
    }

    pub fn quiesced(&self) -> bool {
        self.in_flight.load(Ordering::SeqCst) == 0
    }

    pub(super) fn in_flight_count(&self) -> u64 {
        self.in_flight.load(Ordering::SeqCst)
    }
}

/// One live counter cell. Replacement without a proven writer transition is
/// refused; a refused replace touches nothing.
pub struct CounterCell {
    pub(super) value: AtomicU64,
}

impl CounterCell {
    pub fn new() -> Self {
        Self {
            value: AtomicU64::new(0),
        }
    }

    pub fn increment(&self) {
        self.value.fetch_add(1, Ordering::SeqCst);
    }

    pub fn get(&self) -> u64 {
        self.value.load(Ordering::SeqCst)
    }

    /// Swap the cell only when no writer is active. Returns the exact old
    /// value, so every increment lands either in a returned old value or in
    /// the cell: no replacement loses a concurrent increment.
    pub fn try_replace_quiesced(&self, new: u64, writers: &WriterSet) -> Result<u64, CounterError> {
        match writers.lock.try_write() {
            Ok(_held) => Ok(self.value.swap(new, Ordering::SeqCst)),
            Err(_) => Err(CounterError::WritersActive {
                in_flight: writers.in_flight_count(),
            }),
        }
    }
}

/// Exact allocation lifecycle. Reserved -> Initialized/readback -> Published
/// -> ProducersEnabled -> Retired/Quarantined -> SettlementAcked. Partial
/// attach or readback failure quarantines from Initialized or Published;
/// nothing leaves Quarantined except toward settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocState {
    Reserved,
    Initialized,
    Published,
    ProducersEnabled,
    Retired,
    Quarantined,
    SettlementAcked,
}

/// Illegal allocation transition. The allocation keeps its prior state and
/// payload: failure preserves prior data.
#[derive(Debug, PartialEq, Eq)]
pub struct AllocTransitionError {
    pub from: AllocState,
    pub to: AllocState,
}

impl std::fmt::Display for AllocTransitionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "allocation transition {:?} -> {:?} is illegal",
            self.from, self.to
        )
    }
}

impl std::error::Error for AllocTransitionError {}

/// One allocation moving through [`AllocState`]. `payload_bytes` stands for
/// the prior data a failed transition must preserve.
pub struct Allocation {
    pub(super) id: u64,
    pub(super) state: AllocState,
    pub(super) payload_bytes: u64,
}

impl Allocation {
    pub fn reserve(id: u64, payload_bytes: u64) -> Self {
        Self {
            id,
            state: AllocState::Reserved,
            payload_bytes,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn state(&self) -> AllocState {
        self.state
    }

    pub fn payload_bytes(&self) -> u64 {
        self.payload_bytes
    }

    pub fn transition(&mut self, to: AllocState) -> Result<(), AllocTransitionError> {
        let legal = matches!(
            (self.state, to),
            (AllocState::Reserved, AllocState::Initialized)
                | (AllocState::Initialized, AllocState::Published)
                | (AllocState::Initialized, AllocState::Quarantined)
                | (AllocState::Published, AllocState::ProducersEnabled)
                | (AllocState::Published, AllocState::Quarantined)
                | (AllocState::ProducersEnabled, AllocState::Retired)
                | (AllocState::ProducersEnabled, AllocState::Quarantined)
                | (AllocState::Retired, AllocState::SettlementAcked)
                | (AllocState::Quarantined, AllocState::SettlementAcked)
        );
        if !legal {
            return Err(AllocTransitionError {
                from: self.state,
                to,
            });
        }
        self.state = to;
        Ok(())
    }
}

impl Default for CounterCell {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for WriterSet {
    fn default() -> Self {
        Self::new()
    }
}
