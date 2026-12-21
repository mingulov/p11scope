//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

use super::*;

/// Task 7 (finish plan): adaptive capacity, sustained identity, bounded history.
///
/// Candidate A core: the identity-ticket namespace is already u64 end to end
/// (native `cookie_for`, `ImageIdentity.task_cookie`, `COOKIE_CTL`), with
/// cookie 0 reserved and the bound enforced as an explicit policy comparison.
/// These types version that policy, mirror the allocator semantics
/// (monotonic, no reuse, quota/create/retry accounting) and add the separate
/// live-admission accounting candidate A owes. Candidates B (bounded overlap)
/// and C (stable identity plus replaceable evidence) are modeled with their
/// own transition proofs so the comparison runs all three on one workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketPolicy {
    pub(super) limit: u64,
    pub(super) version: u32,
}

impl TicketPolicy {
    /// Version 1 is the C1 policy: exactly the historical 16,384 lifetime
    /// bound, kept as a literal so later migrations cannot move history.
    pub const fn v1_c1() -> Self {
        Self {
            limit: 16_384,
            version: 1,
        }
    }

    /// Version 2 is the reviewed live policy: the production ticket budget
    /// (`IMAGE_IDENTITY_TICKET_LIMIT`, 262,144). Production loaders publish
    /// this policy's control image.
    pub const fn v2() -> Self {
        Self {
            limit: IMAGE_IDENTITY_TICKET_LIMIT,
            version: 2,
        }
    }

    /// A reviewed wider (or equal) namespace. Version 0 is reserved; version 1
    /// is exactly the historical C1 bound; version 2+ carries an explicit
    /// reviewed limit.
    pub fn reviewed(limit: u64, version: u32) -> Result<Self, String> {
        if version == 0 {
            return Err("ticket policy version 0 is reserved".into());
        }
        if limit == 0 {
            return Err("ticket policy limit must be non-zero".into());
        }
        if version == 1 && limit != 16_384 {
            return Err(format!(
                "ticket policy v1 is exactly the historical C1 bound 16384, not {limit}"
            ));
        }
        Ok(Self { limit, version })
    }

    pub const fn limit(self) -> u64 {
        self.limit
    }

    pub const fn version(self) -> u32 {
        self.version
    }

    /// The exact `COOKIE_CTL` image this policy publishes at load: the limit
    /// with every counter at zero. Pure loader seam; the loader calls this
    /// instead of spelling the constant, so a policy migration is one call
    /// site plus the native/config review.
    pub fn control_image(self) -> p11scope_ebpf_common::ImageIdentityControl {
        p11scope_ebpf_common::ImageIdentityControl {
            limit: self.limit,
            ..Default::default()
        }
    }

    /// Policy-parameterized freshness check mirroring
    /// `attach::inventory::callers::validate_caller_control` for v1.
    pub fn validate_control(
        control: &p11scope_ebpf_common::ImageIdentityControl,
        policy: TicketPolicy,
    ) -> Result<(), String> {
        if control.limit != policy.limit
            || control.next_ticket != 0
            || control.unavailable != 0
            || control.create_failures != 0
            || control.retry_exhausted != 0
        {
            return Err(format!(
                "COOKIE_CTL is not a fresh caller identity control for ticket policy v{}",
                policy.version
            ));
        }
        Ok(())
    }
}

/// CAS attempts per allocation. Mirrors native `COOKIE_CAS_TRIES`.
pub const TICKET_CAS_TRIES: u32 = 8;

/// Scripted allocator fault, mirroring one native failure mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectedFault {
    /// Another racing caller won the ticket CAS; burns one attempt.
    CasContention,
    /// The ticket CAS won but task-storage creation failed; the ticket is
    /// consumed exactly like native and no identity exists for it.
    CreateFailed,
}

/// Ordered fault script consumed by [`TicketAllocator::allocate_with_faults`].
pub struct FaultScript {
    pub(super) script: Vec<InjectedFault>,
    pub(super) cursor: usize,
}

impl FaultScript {
    pub fn new(script: Vec<InjectedFault>) -> Self {
        Self { script, cursor: 0 }
    }

    pub(super) fn next_fault(&mut self) -> Option<InjectedFault> {
        let fault = self.script.get(self.cursor).copied();
        if fault.is_some() {
            self.cursor += 1;
        }
        fault
    }
}

/// Ticket allocation refusal. Always names the resource.
#[derive(Debug, PartialEq, Eq)]
pub enum TicketError {
    Quota { wanted_cookie: u64, limit: u64 },
    CreateFailed { consumed_cookie: u64 },
    RetryExhausted,
}

impl std::fmt::Display for TicketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Quota {
                wanted_cookie,
                limit,
            } => write!(
                f,
                "identity tickets exhausted: cookie {wanted_cookie} exceeds limit {limit}"
            ),
            Self::CreateFailed { consumed_cookie } => write!(
                f,
                "identity tickets storage creation failed: ticket for cookie {consumed_cookie} consumed without an identity"
            ),
            Self::RetryExhausted => write!(
                f,
                "identity tickets CAS retry exhausted after {TICKET_CAS_TRIES} attempts"
            ),
        }
    }
}

impl std::error::Error for TicketError {}

/// Cumulative ticket accounting: attempts, admissions and every refusal mode.
pub struct TicketAccounting {
    pub attempted: u64,
    pub admitted: u64,
    pub quota_refusals: u64,
    pub create_failures: u64,
    pub retries_exhausted: u64,
    pub live_unretired: u64,
    pub next_ticket: u64,
}

/// Monotonic u64 ticket allocator mirroring native `cookie_for`.
///
/// Internal tickets run `0..limit`; the issued cookie is ticket + 1, so
/// cookie 0 stays reserved and cookies run `1..=limit`. Allocation never
/// reuses a cookie, retired or failed: a consumed ticket is gone. The wanted
/// cookie saturates instead of wrapping near u64::MAX, so exhaustion fails
/// closed before any arithmetic wrap.
pub struct TicketAllocator {
    pub(super) policy: TicketPolicy,
    pub(super) next_ticket: u64,
    pub(super) retired: BTreeSet<u64>,
    pub(super) consumed_without_identity: BTreeSet<u64>,
    pub(super) attempted: u64,
    pub(super) admitted: u64,
    pub(super) quota_refusals: u64,
    pub(super) create_failures: u64,
    pub(super) retries_exhausted: u64,
}

impl TicketAllocator {
    pub fn new(policy: TicketPolicy) -> Self {
        Self {
            policy,
            next_ticket: 0,
            retired: BTreeSet::new(),
            consumed_without_identity: BTreeSet::new(),
            attempted: 0,
            admitted: 0,
            quota_refusals: 0,
            create_failures: 0,
            retries_exhausted: 0,
        }
    }

    /// Restore the allocator counter after restart or policy migration.
    /// Every replayed tombstone must name an issued cookie; anything else
    /// fails closed rather than inventing history.
    pub fn restore(
        policy: TicketPolicy,
        next_ticket: u64,
        retired: &[u64],
    ) -> Result<Self, String> {
        if next_ticket > policy.limit {
            return Err(format!(
                "restored ticket counter {next_ticket} exceeds policy limit {}",
                policy.limit
            ));
        }
        let mut tombstones = BTreeSet::new();
        for cookie in retired {
            if *cookie == 0 || *cookie > next_ticket {
                return Err(format!(
                    "restored tombstone {cookie} names no issued cookie below counter {next_ticket}"
                ));
            }
            tombstones.insert(*cookie);
        }
        Ok(Self {
            policy,
            next_ticket,
            retired: tombstones,
            // Restart replay recovers the counter and tombstones only; prior
            // create-failure identities are not distinguished from Active
            // after a restart (native keeps that count in COOKIE_CTL, which
            // the loader seam replays separately). Live accounting proof is
            // controller cell L-T7-7.
            consumed_without_identity: BTreeSet::new(),
            attempted: 0,
            admitted: 0,
            quota_refusals: 0,
            create_failures: 0,
            retries_exhausted: 0,
        })
    }

    pub fn policy(&self) -> TicketPolicy {
        self.policy
    }

    pub fn allocate(&mut self) -> Result<u64, TicketError> {
        self.attempted += 1;
        if self.next_ticket >= self.policy.limit {
            self.quota_refusals += 1;
            return Err(TicketError::Quota {
                wanted_cookie: self.next_ticket.saturating_add(1),
                limit: self.policy.limit,
            });
        }
        let cookie = self
            .next_ticket
            .checked_add(1)
            .expect("ticket below the limit always has a successor cookie");
        self.next_ticket += 1;
        self.admitted += 1;
        Ok(cookie)
    }

    /// Allocate under a scripted contention/failure workload. CAS contention
    /// burns attempts up to [`TICKET_CAS_TRIES`]; a create failure consumes
    /// one ticket exactly like native and reports it.
    pub fn allocate_with_faults(&mut self, faults: &mut FaultScript) -> Result<u64, TicketError> {
        let mut attempts = 0;
        loop {
            match faults.next_fault() {
                None => return self.allocate(),
                Some(InjectedFault::CasContention) => {
                    attempts += 1;
                    if attempts >= TICKET_CAS_TRIES {
                        self.attempted += 1;
                        self.retries_exhausted += 1;
                        return Err(TicketError::RetryExhausted);
                    }
                }
                Some(InjectedFault::CreateFailed) => {
                    self.attempted += 1;
                    if self.next_ticket >= self.policy.limit {
                        self.quota_refusals += 1;
                        return Err(TicketError::Quota {
                            wanted_cookie: self.next_ticket.saturating_add(1),
                            limit: self.policy.limit,
                        });
                    }
                    let cookie = self
                        .next_ticket
                        .checked_add(1)
                        .expect("ticket below the limit always has a successor cookie");
                    self.next_ticket += 1;
                    self.create_failures += 1;
                    self.consumed_without_identity.insert(cookie);
                    return Err(TicketError::CreateFailed {
                        consumed_cookie: cookie,
                    });
                }
            }
        }
    }

    pub fn retire(&mut self, cookie: u64) {
        if cookie != 0
            && cookie <= self.next_ticket
            && !self.consumed_without_identity.contains(&cookie)
        {
            self.retired.insert(cookie);
        }
    }

    pub fn resolve(&self, cookie: u64) -> SlotIdentity {
        if cookie == 0 || cookie > self.next_ticket {
            SlotIdentity::Unknown
        } else if self.consumed_without_identity.contains(&cookie) {
            SlotIdentity::ConsumedWithoutIdentity
        } else if self.retired.contains(&cookie) {
            SlotIdentity::Retired
        } else {
            SlotIdentity::Active
        }
    }

    pub fn accounting(&self) -> TicketAccounting {
        TicketAccounting {
            attempted: self.attempted,
            admitted: self.admitted,
            quota_refusals: self.quota_refusals,
            create_failures: self.create_failures,
            retries_exhausted: self.retries_exhausted,
            live_unretired: self
                .next_ticket
                .saturating_sub(self.retired.len() as u64)
                .saturating_sub(self.consumed_without_identity.len() as u64),
            next_ticket: self.next_ticket,
        }
    }
}
