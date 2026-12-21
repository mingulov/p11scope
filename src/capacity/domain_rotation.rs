//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

use super::*;

/// Which side of an overlap a cookie belongs to. History stays
/// domain-qualified: equal numeric cookies on the two sides never merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainSide {
    Old,
    New,
}

/// Candidate B transition refusal.
#[derive(Debug, PartialEq, Eq)]
pub enum OverlapError {
    OverlapInProgress,
    OldDomainStillProducing,
    TerminalEvidenceUnacked,
}

impl std::fmt::Display for OverlapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OverlapInProgress => {
                f.write_str("identity domains: overlap already in progress; no unbounded chain")
            }
            Self::OldDomainStillProducing => {
                f.write_str("identity domains: old domain still producing; seal it before closing")
            }
            Self::TerminalEvidenceUnacked => {
                f.write_str("identity domains: old domain terminal evidence lacks a durable ack")
            }
        }
    }
}

impl std::error::Error for OverlapError {}

/// Custody receipt for a closed old domain.
#[derive(Debug, PartialEq, Eq)]
pub struct ClosedDomain {
    pub retired_cookies: u64,
    pub aliases_preserved: usize,
}

/// Candidate B: at most two overlapping identity domains. Opening the new
/// domain doubles transient link/map/reader cost (`link_factor` 2) until the
/// old domain is sealed, its terminal evidence acked, and it closes. Same
/// tasks alive across the rollover need explicit cross-domain aliases; the
/// alias map is part of the cost this candidate pays.
pub struct OverlapPair {
    pub(super) old: TicketAllocator,
    pub(super) new: Option<TicketAllocator>,
    pub(super) aliases: BTreeMap<u64, u64>,
    pub(super) old_sealed: bool,
    pub(super) terminal_ack: Option<DurableAck>,
}

impl OverlapPair {
    pub fn single(policy: TicketPolicy) -> Self {
        Self {
            old: TicketAllocator::new(policy),
            new: None,
            aliases: BTreeMap::new(),
            old_sealed: false,
            terminal_ack: None,
        }
    }

    /// New arrivals use the new domain once it exists; otherwise the old one.
    pub fn allocate(&mut self) -> (DomainSide, Result<u64, TicketError>) {
        match self.new.as_mut() {
            Some(new) => (DomainSide::New, new.allocate()),
            None => (DomainSide::Old, self.old.allocate()),
        }
    }

    pub fn retire(&mut self, side: DomainSide, cookie: u64) {
        match (side, self.new.as_mut()) {
            (DomainSide::New, Some(new)) => new.retire(cookie),
            _ => self.old.retire(cookie),
        }
    }

    pub fn begin_overlap(&mut self, policy: TicketPolicy) -> Result<(), OverlapError> {
        if self.new.is_some() {
            return Err(OverlapError::OverlapInProgress);
        }
        self.new = Some(TicketAllocator::new(policy));
        Ok(())
    }

    /// Record that the same task holds `old_cookie` on the old domain and
    /// `new_cookie` on the new one. Explicit by construction: never derived
    /// from PID/starttime.
    pub fn alias_same_task(&mut self, old_cookie: u64, new_cookie: u64) {
        self.aliases.insert(old_cookie, new_cookie);
    }

    pub fn alias_count(&self) -> usize {
        self.aliases.len()
    }

    /// Transient cost factor: 2 while two domains are attached, else 1.
    pub fn link_factor(&self) -> u64 {
        u64::from(self.new.is_some()) + 1
    }

    pub fn seal_old_domain(&mut self) {
        self.old_sealed = true;
    }

    pub fn ack_old_terminal(&mut self, ack: DurableAck) {
        self.terminal_ack = Some(ack);
    }

    pub fn close_old_domain(&mut self) -> Result<ClosedDomain, OverlapError> {
        if !self.old_sealed {
            return Err(OverlapError::OldDomainStillProducing);
        }
        if self.terminal_ack.is_none() {
            return Err(OverlapError::TerminalEvidenceUnacked);
        }
        let Some(new) = self.new.take() else {
            return Err(OverlapError::OldDomainStillProducing);
        };
        let retired_cookies = self.old.accounting().admitted;
        self.old = new;
        self.old_sealed = false;
        self.terminal_ack = None;
        Ok(ClosedDomain {
            retired_cookies,
            aliases_preserved: self.aliases.len(),
        })
    }
}

/// Candidate C store-transition refusal.
#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    RotationInProgress,
    WriterCountMismatch {
        at_seal: u64,
        redirected: u64,
    },
    UnackedRelease {
        covered_through: u64,
        needed_through: u64,
    },
    NothingToRelease,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RotationInProgress => f.write_str(
                "evidence store: a retired store is still unreleased; no rotation chain",
            ),
            Self::WriterCountMismatch {
                at_seal,
                redirected,
            } => write!(
                f,
                "evidence store: {redirected} writers redirected but {at_seal} were live at seal"
            ),
            Self::UnackedRelease {
                covered_through,
                needed_through,
            } => write!(
                f,
                "evidence store: ack covers record {covered_through} but release needs {needed_through}"
            ),
            Self::NothingToRelease => f.write_str("evidence store: no retired store to release"),
        }
    }
}

impl std::error::Error for StoreError {}

/// A sealed retired evidence store awaiting writer proof and a covering ack.
#[derive(Debug)]
pub struct SealedStore {
    pub epoch: u64,
    pub base_id: u64,
    pub records: u64,
    pub writers_at_seal: u64,
}

/// Candidate C: stable identity with a separately replaceable evidence
/// store. Rotation seals the active store and opens a new epoch; the retired
/// store releases only after an exact writer-redirection proof plus a
/// durable ack covering every retired record. At most one retired store
/// pends at a time.
pub struct EvidenceRotation {
    pub(super) active_epoch: u64,
    pub(super) active_next_id: u64,
    pub(super) active_records: u64,
    pub(super) retired: Option<SealedStore>,
    pub(super) redirected: Option<u64>,
}

impl EvidenceRotation {
    pub fn new() -> Self {
        Self {
            active_epoch: 0,
            active_next_id: 0,
            active_records: 0,
            retired: None,
            redirected: None,
        }
    }

    pub fn append(&mut self, records: u64) {
        self.active_next_id += records;
        self.active_records += records;
    }

    pub fn rotate(&mut self, writers_at_seal: u64) -> Result<(), StoreError> {
        if self.retired.is_some() {
            return Err(StoreError::RotationInProgress);
        }
        let base_id = self.active_next_id - self.active_records;
        self.retired = Some(SealedStore {
            epoch: self.active_epoch,
            base_id,
            records: self.active_records,
            writers_at_seal,
        });
        self.active_epoch += 1;
        self.active_records = 0;
        self.redirected = None;
        Ok(())
    }

    pub fn redirect_writers(&mut self, redirected: u64) -> Result<(), StoreError> {
        let Some(retired) = self.retired.as_ref() else {
            return Err(StoreError::NothingToRelease);
        };
        if redirected != retired.writers_at_seal {
            return Err(StoreError::WriterCountMismatch {
                at_seal: retired.writers_at_seal,
                redirected,
            });
        }
        self.redirected = Some(redirected);
        Ok(())
    }

    pub fn release_retired(&mut self, ack: &DurableAck) -> Result<SealedStore, StoreError> {
        let Some(retired) = self.retired.as_ref() else {
            return Err(StoreError::NothingToRelease);
        };
        if self.redirected != Some(retired.writers_at_seal) {
            return Err(StoreError::WriterCountMismatch {
                at_seal: retired.writers_at_seal,
                redirected: self.redirected.unwrap_or(0),
            });
        }
        let needed = retired.base_id + retired.records.saturating_sub(1);
        if ack.through_id < needed {
            return Err(StoreError::UnackedRelease {
                covered_through: ack.through_id,
                needed_through: needed,
            });
        }
        self.redirected = None;
        Ok(self.retired.take().expect("retired store checked above"))
    }
}

impl Default for EvidenceRotation {
    fn default() -> Self {
        Self::new()
    }
}
