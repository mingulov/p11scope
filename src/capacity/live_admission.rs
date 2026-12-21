//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

use super::*;

/// Live-admission refusal. Always names the resource.
#[derive(Debug, PartialEq, Eq)]
pub enum AdmissionError {
    LiveBudgetExhausted { cookie: u64, cap: usize },
    DuplicateReservation { cookie: u64 },
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LiveBudgetExhausted { cookie, cap } => write!(
                f,
                "live admissions exhausted: cookie {cookie} refused at cap {cap}"
            ),
            Self::DuplicateReservation { cookie } => write!(
                f,
                "live admissions duplicate reservation for cookie {cookie}"
            ),
        }
    }
}

impl std::error::Error for AdmissionError {}

/// Cumulative live-admission accounting, separate from ticket accounting.
pub struct LiveAccounting {
    pub admitted_total: u64,
    pub refused_total: u64,
    pub rollbacks: u64,
    pub releases: u64,
    pub live: usize,
    pub peak_live: usize,
}

/// A reservation that a failed creation can still roll back. Opaque: only
/// [`LiveAdmission`] mints it, and `admit`/`rollback` consume it.
#[derive(Debug)]
pub struct AdmissionReservation {
    pub(super) cookie: u64,
}

/// Proof that live storage for the cookie exists. Only this token releases
/// the admission: a lossy exit hint or a bare cookie cannot free the budget.
#[derive(Debug)]
pub struct StorageToken {
    pub(super) cookie: u64,
}

/// Candidate A live-admission accounting, independent of the ticket
/// namespace. Reserve-then-admit lets a failed creation roll its reservation
/// back instead of leaking budget; release requires the storage token tied
/// to actual storage/task lifetime.
pub struct LiveAdmission {
    pub(super) cap: usize,
    pub(super) reserved: BTreeSet<u64>,
    pub(super) live: BTreeSet<u64>,
    pub(super) peak_live: usize,
    pub(super) admitted_total: u64,
    pub(super) refused_total: u64,
    pub(super) rollbacks: u64,
    pub(super) releases: u64,
}

impl LiveAdmission {
    pub fn new(cap: usize) -> Result<Self, String> {
        if cap == 0 {
            return Err("live admission cap must be non-zero".into());
        }
        Ok(Self {
            cap,
            reserved: BTreeSet::new(),
            live: BTreeSet::new(),
            peak_live: 0,
            admitted_total: 0,
            refused_total: 0,
            rollbacks: 0,
            releases: 0,
        })
    }

    pub fn reserve(&mut self, cookie: u64) -> Result<AdmissionReservation, AdmissionError> {
        if self.reserved.contains(&cookie) || self.live.contains(&cookie) {
            return Err(AdmissionError::DuplicateReservation { cookie });
        }
        if self.reserved.len() + self.live.len() >= self.cap {
            self.refused_total += 1;
            return Err(AdmissionError::LiveBudgetExhausted {
                cookie,
                cap: self.cap,
            });
        }
        self.reserved.insert(cookie);
        Ok(AdmissionReservation { cookie })
    }

    pub fn admit(&mut self, reservation: AdmissionReservation) -> StorageToken {
        assert!(
            self.reserved.remove(&reservation.cookie),
            "admission reservation must be outstanding"
        );
        self.live.insert(reservation.cookie);
        self.admitted_total += 1;
        self.peak_live = self.peak_live.max(self.live.len());
        StorageToken {
            cookie: reservation.cookie,
        }
    }

    pub fn rollback(&mut self, reservation: AdmissionReservation) {
        assert!(
            self.reserved.remove(&reservation.cookie),
            "rolled-back reservation must be outstanding"
        );
        self.rollbacks += 1;
    }

    pub fn release(&mut self, token: StorageToken) {
        assert!(
            self.live.remove(&token.cookie),
            "released token must name a live admission"
        );
        self.releases += 1;
    }

    pub fn live_count(&self) -> usize {
        self.live.len()
    }

    pub fn accounting(&self) -> LiveAccounting {
        LiveAccounting {
            admitted_total: self.admitted_total,
            refused_total: self.refused_total,
            rollbacks: self.rollbacks,
            releases: self.releases,
            live: self.live.len(),
            peak_live: self.peak_live,
        }
    }
}
