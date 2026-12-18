//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! File input for pending provider rows. All reads and stamps use
//! the row's open file. Only a checked result leaves the reader.

mod grant;
mod retained_charge;

use super::{
    CaptureWorkBudget, DETAILED_CAPTURE_IO_BYTES, DiscoveryPolicy, INVENTORY_WINDOW_IO_BYTES,
    IO_CEILING_REASON, MAX_CONSECUTIVE_INTERRUPTED_READS, PER_OBJECT_ALLOWANCE_REASON, Pin,
    WORK_CEILING_REASON, standard_function_names,
};
use crate::discovery::scan_pass::ChargeOutcome;
use grant::{Grant, Native};
pub(crate) use grant::{Ledger, Stamp};
use p11scope_manifest::elf::{
    MAX_BOUNDED_PROOF_BYTES,
    file_build::{
        Attempt, Complete, Debit, Fault, FileBuild, Goal, Positioned, Screen, Site, Stop, Work,
    },
};
use p11scope_manifest::identity::InspectedObject;
use retained_charge::Charge;
pub(crate) use retained_charge::Reservations;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    Raw,
    Metadata,
    Snapshot,
    Pin,
}

impl Purpose {
    fn goal(self) -> Goal {
        match self {
            Self::Raw | Self::Metadata => Goal::Raw,
            Self::Snapshot => Goal::Snapshot,
            Self::Pin => Goal::Inspect,
        }
    }

    fn build(self, length: u64, policy: DiscoveryPolicy, retention: u64) -> FileBuild {
        let window = match policy {
            DiscoveryPolicy::Inventory(_) => INVENTORY_WINDOW_IO_BYTES,
            DiscoveryPolicy::DetailedLegacy => DETAILED_CAPTURE_IO_BYTES,
        };
        let names = if self == Self::Metadata {
            Vec::new()
        } else {
            standard_function_names()
        };
        FileBuild::new(self.goal(), &names, length, window, retention)
    }
}

#[derive(Debug)]
enum State {
    Reading(Box<FileBuild>),
    Closing(Box<Result<Complete, Fault>>),
    Screened,
    Finished,
}

/// The table owns this state alongside the selected File. There is
/// no lookup by pathname, public file key or previous digest offset.
#[derive(Debug)]
pub(crate) struct FileInput {
    file: File,
    start: Stamp,
    purpose: Purpose,
    state: State,
    ledger: Ledger,
    charge: Charge,
    recheck: bool,
    interrupts: u32,
}

impl FileInput {
    pub(crate) fn open(
        file: File,
        budget: &mut CaptureWorkBudget,
        purpose: Purpose,
        current: &dyn Fn() -> bool,
    ) -> Result<Self, Stop> {
        Self::with_retention(file, budget, purpose, current, MAX_BOUNDED_PROOF_BYTES)
    }

    pub(in crate::discovery::scan) fn with_retention(
        file: File,
        budget: &mut CaptureWorkBudget,
        purpose: Purpose,
        current: &dyn Fn() -> bool,
        retention: u64,
    ) -> Result<Self, Stop> {
        let mut ledger = Ledger::default();
        let start = Grant {
            budget,
            current,
            ledger: &mut ledger,
        }
        .stamp(file.as_fd(), &mut 0)?;
        if start.length == 0 {
            return Err(Fault::Stamp.into());
        }
        Ok(Self {
            file,
            start,
            purpose,
            state: State::Reading(Box::new(purpose.build(
                start.length,
                budget.policy(),
                retention,
            ))),
            ledger,
            charge: Charge::new(budget),
            recheck: false,
            interrupts: 0,
        })
    }

    pub(crate) fn into_file(self) -> File {
        self.file
    }

    pub(crate) fn confirm_screen(
        &self,
        budget: &mut CaptureWorkBudget,
        current: &dyn Fn() -> bool,
    ) -> Result<Purpose, Stop> {
        self.screened(budget)?;
        self.start.verify(self.file.as_fd(), budget, current)?;
        Ok(self.purpose)
    }

    fn screened(&self, budget: &CaptureWorkBudget) -> Result<(), Fault> {
        self.charge.check(budget)?;
        if matches!(self.state, State::Screened) {
            Ok(())
        } else {
            Err(Fault::LostInput)
        }
    }

    /// The digest is a different operation on the screened open.
    pub(crate) fn start_pin(&mut self, budget: &CaptureWorkBudget) -> Result<(), Fault> {
        self.screened(budget)?;
        self.purpose = Purpose::Pin;
        self.ledger = Ledger::default();
        self.recheck = true;
        self.state = State::Reading(Box::new(self.purpose.build(
            self.start.length,
            budget.policy(),
            MAX_BOUNDED_PROOF_BYTES,
        )));
        Ok(())
    }

    pub(crate) fn stamp(&self) -> Stamp {
        self.start
    }
    pub(crate) fn purpose(&self) -> Purpose {
        self.purpose
    }
    pub(crate) fn ledger(&self) -> Ledger {
        self.ledger
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match &self.state {
                State::Reading(build) => build.retained_bytes(),
                State::Closing(result) => {
                    size_of_val(result.as_ref())
                        + match result.as_ref() {
                            Ok(value) => value.retained_bytes() - size_of::<Complete>(),
                            Err(Fault::Format(s)) => s.capacity(),
                            Err(_) => 0,
                        }
                }
                State::Finished | State::Screened => 0,
            }
    }

    pub(crate) fn advance(
        &mut self,
        budget: &mut CaptureWorkBudget,
        current: &dyn Fn() -> bool,
    ) -> Result<Ready, Stop> {
        let owner = self.charge.check(budget);
        self.charge.release();
        if let Err(fault) = owner {
            self.state = State::Finished;
            return Err(fault.into());
        }
        let mut grant = Grant {
            budget,
            current,
            ledger: &mut self.ledger,
        };
        let result = advance(
            &mut self.state,
            self.start,
            self.file.as_fd(),
            &mut grant,
            self.recheck,
            &mut self.interrupts,
        );
        if matches!(result, Err(Stop::Yield(_))) {
            self.recheck = true;
            if let Err(fault) = self.charge.park(budget, self.retained_bytes()) {
                self.state = State::Finished;
                return Err(fault.into());
            }
        } else {
            self.state = State::Finished;
        }
        let value = result?;
        let heap = value.retained_bytes() - size_of::<Complete>();
        let mut charge = Charge::new(budget);
        match value {
            Complete::Screen(screen) => {
                charge.park(budget, heap + size_of::<Screening>())?;
                self.state = State::Screened;
                Ok(Ready::Screen(Box::new(Screening {
                    screen,
                    _charge: charge,
                })))
            }
            Complete::Inspected(object) => {
                if self.purpose() != Purpose::Pin || self.ledger.moved != self.start.length {
                    return Err(Fault::LostInput.into());
                }
                charge.park(budget, heap + size_of::<Inspection>())?;
                Ok(Ready::Pin(Box::new(Inspection {
                    stamp: self.start,
                    object,
                    charge,
                })))
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct Screening {
    screen: Screen,
    _charge: Charge,
}

impl Screening {
    pub(crate) fn screen(&self) -> &Screen {
        &self.screen
    }
}

#[derive(Debug)]
pub(crate) enum Ready {
    Screen(Box<Screening>),
    Pin(Box<Inspection>),
}

fn advance(
    state: &mut State,
    start: Stamp,
    fd: BorrowedFd<'_>,
    grant: &mut Grant<'_>,
    recheck: bool,
    interrupts: &mut u32,
) -> Result<Complete, Stop> {
    if let State::Reading(build) = state {
        if recheck && grant.stamp(fd, interrupts)? != start {
            return Err(Fault::Changed.into());
        }
        let mut native = Native {
            fd,
            goal: build.goal(),
        };
        let result = match build.advance(&mut native, grant) {
            Err(Stop::Yield(reason)) => return Err(Stop::Yield(reason)),
            Err(Stop::Refused(fault @ (Fault::Denied(_) | Fault::Cancelled))) => {
                return Err(fault.into());
            }
            Err(Stop::Refused(fault)) => Err(fault),
            Ok(value) => Ok(value),
        };
        if build.moved() != grant.ledger.moved
            || build.proof() != grant.ledger.logical.hash
            || grant.ledger.paid != grant.ledger.logical.units()
        {
            return Err(Fault::LostInput.into());
        }
        *state = State::Closing(Box::new(result));
    }
    let State::Closing(_) = state else {
        return Err(Fault::LostInput.into());
    };
    if grant.stamp(fd, interrupts)? != start {
        return Err(Fault::Changed.into());
    }
    grant.check()?;
    let State::Closing(result) = std::mem::replace(state, State::Finished) else {
        unreachable!()
    };
    (*result).map_err(Stop::Refused)
}

/// A completed scan pin stays separate from a manifest batch.
#[derive(Debug)]
pub(crate) struct Inspection {
    stamp: Stamp,
    object: InspectedObject,
    charge: Charge,
}

impl Inspection {
    #[cfg(test)]
    pub(crate) fn object(&self) -> &InspectedObject {
        &self.object
    }

    pub(crate) fn check_owner(&self, budget: &CaptureWorkBudget) -> Result<(), Fault> {
        self.charge.check(budget)
    }

    pub(crate) fn checked(
        self,
        fd: BorrowedFd<'_>,
        budget: &mut CaptureWorkBudget,
        current: &dyn Fn() -> bool,
    ) -> Result<InspectedObject, Stop> {
        self.check_owner(budget)?;
        self.stamp.verify(fd, budget, current)?;
        Ok(self.object)
    }
}

impl Stamp {
    pub(crate) fn verify(
        self,
        fd: BorrowedFd<'_>,
        budget: &mut CaptureWorkBudget,
        current: &dyn Fn() -> bool,
    ) -> Result<(), Stop> {
        let mut grant = Grant {
            budget,
            current,
            ledger: &mut Ledger::default(),
        };
        if grant.stamp(fd, &mut 0)? != self {
            return Err(Fault::Changed.into());
        }
        grant.check()
    }
}

#[cfg(test)]
mod checks;
