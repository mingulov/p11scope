//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One permit per native attempt. The physical and logical ledgers
//! meet here. The proof meter counts hash visits to already paid bytes.

use super::{
    Attempt, CaptureWorkBudget, ChargeOutcome, Debit, Fault, Goal, IO_CEILING_REASON,
    MAX_CONSECUTIVE_INTERRUPTED_READS, PER_OBJECT_ALLOWANCE_REASON, Pin, Positioned, Site, Stop,
    WORK_CEILING_REASON, Work,
};
use crate::discovery::identity::pin_from_stat;
use crate::process::metered_io;
use std::os::fd::{AsRawFd as _, BorrowedFd};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub(crate) pin: Pin,
    device: u64,
    pub(super) length: u64,
    modified: (i64, i64),
}

impl Stamp {
    pub(super) fn from_stat(stat: libc::stat) -> Result<Self, Fault> {
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG || stat.st_size < 0 {
            return Err(Fault::Stamp);
        }
        Ok(Self {
            pin: pin_from_stat(&stat),
            device: stat.st_dev,
            length: stat.st_size as u64,
            modified: (stat.st_mtime, stat.st_mtime_nsec),
        })
    }
}

/// Counters refer to one operation on one held file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ledger {
    pub(crate) attempts: u64,
    pub(crate) moved: u64,
    pub(crate) logical: Debit,
    pub(crate) paid: u64,
}

pub(super) struct Grant<'a> {
    pub(super) budget: &'a mut CaptureWorkBudget,
    pub(super) current: &'a dyn Fn() -> bool,
    pub(super) ledger: &'a mut Ledger,
}

impl Grant<'_> {
    pub(super) fn check(&mut self) -> Result<(), Stop> {
        if !(self.current)() {
            return Err(Fault::Cancelled.into());
        }
        if !self.budget.may_mutate_retained_state() {
            return Err(Fault::LostInput.into());
        }
        if let Some(reason) = self.budget.stopped_now() {
            return Err(self.stop(reason));
        }
        Ok(())
    }

    fn stop(&self, reason: &'static str) -> Stop {
        match reason {
            IO_CEILING_REASON if self.budget.pass_owner_ref().io_allowance() != 0 => {
                Stop::Yield(reason)
            }
            WORK_CEILING_REASON
                if self.budget.pass_owner_ref().work_allowance_for_scheduling() > 1 =>
            {
                Stop::Yield(reason)
            }
            _ => Stop::Refused(Fault::Denied(reason)),
        }
    }

    fn charge(&mut self, units: u64) -> Result<(), Stop> {
        self.check()?;
        match self.budget.pass_owner().charge_work(units) {
            ChargeOutcome::Admitted => Ok(()),
            ChargeOutcome::Stopped {
                reason,
                terminal: true,
            } => Err(Fault::Denied(reason).into()),
            ChargeOutcome::Stopped { reason, .. } => Err(self.stop(reason)),
        }
    }

    fn attempt(&mut self) -> Result<(), Stop> {
        self.charge(1)?;
        self.ledger.attempts += 1;
        Ok(())
    }

    pub(super) fn stamp(
        &mut self,
        fd: BorrowedFd<'_>,
        interrupts: &mut u32,
    ) -> Result<Stamp, Stop> {
        loop {
            let mut permit = Ok(());
            let result = metered_io::fstat(fd.as_raw_fd(), &mut || {
                permit = self.attempt();
                permit.is_ok()
            });
            permit?;
            match result.ok_or(Fault::Stamp)? {
                Ok(stat) => {
                    *interrupts = 0;
                    return Ok(Stamp::from_stat(stat)?);
                }
                Err(error)
                    if error.interrupted() && *interrupts < MAX_CONSECUTIVE_INTERRUPTED_READS =>
                {
                    *interrupts += 1;
                }
                Err(_) => return Err(Fault::Stamp.into()),
            }
        }
    }
}

impl Work for Grant<'_> {
    fn pay(&mut self, debit: Debit, already_paid: u64) -> Result<u64, Stop> {
        let due = debit
            .units()
            .checked_sub(already_paid)
            .ok_or(Fault::LostInput)?;
        let grant = self.budget.pass_owner_ref().file_work_slice(due);
        self.charge(grant)?;
        if already_paid == 0 {
            let tally = &mut self.ledger.logical;
            tally.entries += debit.entries;
            tally.table_bytes += debit.table_bytes;
            tally.walk += debit.walk;
            tally.hash.bytes += debit.hash.bytes;
            tally.hash.steps += debit.hash.steps;
            tally.hash.exhausted |= debit.hash.exhausted;
        }
        self.ledger.paid += grant;
        Ok(grant)
    }
}

pub(super) struct Native<'a> {
    pub(super) fd: BorrowedFd<'a>,
    pub(super) goal: Goal,
}

impl Positioned<Grant<'_>> for Native<'_> {
    fn once(
        &mut self,
        grant: &mut Grant<'_>,
        site: Site,
        offset: u64,
        bytes: &mut [u8],
    ) -> Result<Attempt, Stop> {
        grant.check()?;
        let hash = self.goal == Goal::Inspect;
        let operation = (!hash).then_some(grant.ledger.moved);
        let allowed = grant
            .budget
            .pass_owner()
            .file_allowance(operation, bytes.len());
        if allowed == 0 {
            if operation.is_some_and(|n| {
                grant.budget.pass_owner_ref().io_shortfall_reason(n) == PER_OBJECT_ALLOWANCE_REASON
            }) {
                return Err(Fault::Denied(PER_OBJECT_ALLOWANCE_REASON).into());
            }
            grant.budget.note_io_refusal();
            return Err(grant.stop(IO_CEILING_REASON));
        }
        let mut permit = Ok(());
        let read = metered_io::pread_once(self.fd, &mut bytes[..allowed], offset, &mut || {
            permit = grant.attempt();
            permit.is_ok()
        });
        permit?;
        match read.ok_or(Fault::Read(site))? {
            Ok(n) => {
                if hash {
                    grant.budget.record_io(n);
                } else {
                    grant.budget.record_window_io(n);
                }
                grant.ledger.moved += n as u64;
                Ok(Attempt::Moved(n))
            }
            Err(error) if error.interrupted() => Ok(Attempt::Interrupted),
            Err(_) => Err(Fault::Read(site).into()),
        }
    }
}
