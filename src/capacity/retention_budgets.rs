//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

/// RAM, history or disk budget refusal. Always names the resource.
#[derive(Debug, PartialEq, Eq)]
pub enum BudgetError {
    RamExhausted { wanted: u64, available: u64 },
    HistoryExhausted { wanted: u64, cap: u64 },
    DiskExhausted { wanted: u64, available: u64 },
}

impl std::fmt::Display for BudgetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RamExhausted { wanted, available } => write!(
                f,
                "RAM budget exhausted: wanted {wanted} bytes with {available} available"
            ),
            Self::HistoryExhausted { wanted, cap } => write!(
                f,
                "history budget exhausted: wanted {wanted} records at cap {cap}"
            ),
            Self::DiskExhausted { wanted, available } => write!(
                f,
                "disk budget exhausted: wanted {wanted} bytes with {available} available"
            ),
        }
    }
}

impl std::error::Error for BudgetError {}

/// Live RAM byte budget with peak tracking.
pub struct RamBudget {
    pub(super) limit: u64,
    pub(super) current: u64,
    pub(super) peak: u64,
}

impl RamBudget {
    pub fn new(limit: u64) -> Result<Self, String> {
        if limit == 0 {
            return Err("RAM budget must be non-zero".into());
        }
        Ok(Self {
            limit,
            current: 0,
            peak: 0,
        })
    }

    pub fn acquire(&mut self, bytes: u64) -> Result<(), BudgetError> {
        if bytes > self.limit - self.current {
            return Err(BudgetError::RamExhausted {
                wanted: bytes,
                available: self.limit - self.current,
            });
        }
        self.current += bytes;
        self.peak = self.peak.max(self.current);
        Ok(())
    }

    pub fn release(&mut self, bytes: u64) {
        self.current = self.current.saturating_sub(bytes);
    }

    pub fn current(&self) -> u64 {
        self.current
    }

    pub fn peak(&self) -> u64 {
        self.peak
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }
}

/// Retained-history record budget, independent of live RAM.
pub struct HistoryBudget {
    pub(super) cap: u64,
    pub(super) current: u64,
    pub(super) peak: u64,
}

impl HistoryBudget {
    pub fn new(cap: u64) -> Result<Self, String> {
        if cap == 0 {
            return Err("history budget must be non-zero".into());
        }
        Ok(Self {
            cap,
            current: 0,
            peak: 0,
        })
    }

    pub fn acquire_records(&mut self, records: u64) -> Result<(), BudgetError> {
        if records > self.cap - self.current {
            return Err(BudgetError::HistoryExhausted {
                wanted: records,
                cap: self.cap,
            });
        }
        self.current += records;
        self.peak = self.peak.max(self.current);
        Ok(())
    }

    pub fn release_records(&mut self, records: u64) {
        self.current = self.current.saturating_sub(records);
    }

    pub fn current(&self) -> u64 {
        self.current
    }

    pub fn peak(&self) -> u64 {
        self.peak
    }

    pub fn cap(&self) -> u64 {
        self.cap
    }
}

/// Durable-sink disk byte budget with full-sink refusal semantics.
pub struct DiskBudget {
    pub(super) limit: u64,
    pub(super) used: u64,
    pub(super) peak: u64,
}

impl DiskBudget {
    pub fn new(limit: u64) -> Result<Self, String> {
        if limit == 0 {
            return Err("disk budget must be non-zero".into());
        }
        Ok(Self {
            limit,
            used: 0,
            peak: 0,
        })
    }

    pub fn acquire(&mut self, bytes: u64) -> Result<(), BudgetError> {
        if bytes > self.limit - self.used {
            return Err(BudgetError::DiskExhausted {
                wanted: bytes,
                available: self.limit - self.used,
            });
        }
        self.used += bytes;
        self.peak = self.peak.max(self.used);
        Ok(())
    }

    pub fn release(&mut self, bytes: u64) {
        self.used = self.used.saturating_sub(bytes);
    }

    pub fn used(&self) -> u64 {
        self.used
    }

    pub fn available(&self) -> u64 {
        self.limit - self.used
    }

    pub fn peak(&self) -> u64 {
        self.peak
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }
}
