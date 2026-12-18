//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A pending row owns the reader. A cursor can only select that row.
//! A completed inspection travels once with its lease.

use super::{
    Arc, Closed, Cursor, EntryMeta, File, Held, Lease, Loss, MappedFile, MountTableCache, Mutex,
    PinOutcome, ProvedEntry, Request, ScanFiles, ScannedModule, SelectedFile,
};
use crate::discovery::identity::{HeldInspection, pin_held_file};
use crate::discovery::scan::{
    CaptureWorkBudget,
    file_input::{FileInput, Inspection, Ledger, Purpose, Ready, Screening},
};
use p11scope_manifest::elf::file_build::{Fault, Stop};
use std::os::fd::AsFd as _;

#[derive(Debug)]
pub(super) enum Source {
    Plain(SelectedFile),
    Metered {
        reader: Mutex<Option<Box<FileInput>>>,
        lower: Option<(u32, MappedFile)>,
    },
}

impl Source {
    pub(super) fn plain(&self) -> Result<&SelectedFile, Loss> {
        match self {
            Self::Plain(selected) => Ok(selected),
            Self::Metered { .. } => Err(Loss::Selection),
        }
    }

    pub(super) fn lower(&self) -> Option<(u32, MappedFile)> {
        match self {
            Self::Plain(selected) => selected.lower,
            Self::Metered { lower, .. } => *lower,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Winner {
    lease: Lease,
    inspection: Box<Inspection>,
}

#[derive(Debug)]
pub(crate) enum ReadStep {
    Parked {
        cursor: Cursor,
        reason: &'static str,
        ledger: Ledger,
    },
    Screened {
        lease: Lease,
        screen: Box<Screening>,
        ledger: Ledger,
    },
    Pinned {
        winner: Winner,
        ledger: Ledger,
    },
}

enum Action {
    Continue(Purpose),
    Pin,
}

// Only a parked, stamped row can promise a continuation.
fn loss(stop: Stop) -> Loss {
    match stop {
        Stop::Refused(fault) => Loss::Input(fault),
        Stop::Yield(reason) => Loss::Input(Fault::Denied(reason)),
    }
}

impl ScanFiles<'_> {
    pub(crate) fn begin_input(
        &mut self,
        req: Request<'_>,
        budget: &mut CaptureWorkBudget,
        purpose: Purpose,
        open: impl FnOnce() -> Result<File, PinOutcome>,
    ) -> Result<ReadStep, Loss> {
        if purpose == Purpose::Pin {
            return Err(Loss::Selection);
        }
        let id = self.reserve(req)?;
        let file = open().map_err(Loss::Pin)?;
        self.open_input(id, req, budget, purpose, file, None)
    }

    fn open_input(
        &mut self,
        id: super::RowId,
        req: Request<'_>,
        budget: &mut CaptureWorkBudget,
        purpose: Purpose,
        file: File,
        lower: Option<(u32, MappedFile)>,
    ) -> Result<ReadStep, Loss> {
        req.check()?;
        let reader = FileInput::open(file, budget, purpose, &|| {
            self.table.check_job().is_ok() && (req.current)()
        })
        .map_err(loss)?;
        let lease = self.store(
            id,
            req,
            Source::Metered {
                reader: Mutex::new(Some(Box::new(reader))),
                lower,
            },
        )?;
        let cursor = lease.cursor();
        self.resume_input(lease, &cursor, req, budget, purpose)
    }

    /// A selected lower starts afresh in its predecessor's paid seat.
    pub(crate) fn lower_input(
        &mut self,
        lease: Lease,
        cursor: &Cursor,
        req: Request<'_>,
        budget: &mut CaptureWorkBudget,
        select: impl FnOnce() -> Result<crate::discovery::scan::LowerProof, PinOutcome>,
    ) -> Result<ReadStep, Loss> {
        let row = self.scoped(&lease, cursor, req)?;
        req.check()?;
        let Source::Metered {
            reader,
            lower: None,
        } = &row.source
        else {
            return Err(Loss::Selection);
        };
        self.check_fd(req)?;
        let id = self.table.try_row().ok_or(Loss::Exhausted)?;
        let input = reader.lock().unwrap().take().ok_or(Loss::Stale)?;
        let current = || self.table.check_job().is_ok() && (req.current)();
        let purpose = input.confirm_screen(budget, &current).map_err(loss)?;
        let lower = select().map_err(Loss::Pin)?;
        input.confirm_screen(budget, &current).map_err(loss)?;
        drop(input);
        drop(row);
        drop(lease);
        self.open_input(
            id,
            req,
            budget,
            purpose,
            lower.file,
            Some((lower.candidate, lower.mapped)),
        )
    }

    pub(crate) fn resume_input(
        &mut self,
        lease: Lease,
        cursor: &Cursor,
        req: Request<'_>,
        budget: &mut CaptureWorkBudget,
        purpose: Purpose,
    ) -> Result<ReadStep, Loss> {
        self.advance_input(lease, cursor, req, budget, Action::Continue(purpose))
    }

    pub(crate) fn start_pin(
        &mut self,
        lease: Lease,
        cursor: &Cursor,
        req: Request<'_>,
        budget: &mut CaptureWorkBudget,
    ) -> Result<ReadStep, Loss> {
        self.advance_input(lease, cursor, req, budget, Action::Pin)
    }

    fn advance_input(
        &mut self,
        lease: Lease,
        cursor: &Cursor,
        req: Request<'_>,
        budget: &mut CaptureWorkBudget,
        action: Action,
    ) -> Result<ReadStep, Loss> {
        let row = self.scoped(&lease, cursor, req)?;
        req.check()?;
        let Source::Metered { reader, .. } = &row.source else {
            return Err(Loss::Selection);
        };
        // The table is exclusively borrowed. No mutex covers I/O.
        let mut input = reader.lock().unwrap().take().ok_or(Loss::Stale)?;
        match action {
            Action::Continue(purpose) if input.purpose() != purpose => return Err(Loss::Selection),
            Action::Continue(_) => {}
            Action::Pin => input.start_pin(budget).map_err(Loss::Input)?,
        }
        let result = input.advance(budget, &|| {
            self.table.check_job().is_ok() && (req.current)()
        });
        self.table.check_job()?;
        req.check()?;
        let ledger = input.ledger();
        *reader.lock().unwrap() = Some(input);
        match result {
            Err(Stop::Yield(reason)) => {
                self.queue(lease)?;
                Ok(ReadStep::Parked {
                    cursor: cursor.clone(),
                    reason,
                    ledger,
                })
            }
            Err(stop) => Err(loss(stop)),
            Ok(Ready::Screen(screen)) => Ok(ReadStep::Screened {
                lease,
                screen,
                ledger,
            }),
            Ok(Ready::Pin(inspection)) => Ok(ReadStep::Pinned {
                winner: Winner { lease, inspection },
                ledger,
            }),
        }
    }

    pub(crate) fn close_input<'a>(
        &mut self,
        winner: Winner,
        req: Request<'_>,
        module: &'a ScannedModule,
    ) -> Result<Closed<'a>, Loss> {
        let Winner { lease, inspection } = winner;
        let row = self.scoped(&lease, &lease.0, req)?;
        req.check()?;
        if !row.accepts(module) {
            return Err(Loss::Selection);
        }
        Ok(Closed {
            lease,
            module,
            inspection: Some(inspection),
        })
    }

    pub(super) fn promote_input(
        &mut self,
        closed: Closed<'_>,
        req: Request<'_>,
        mounts: &mut MountTableCache,
        budget: &mut CaptureWorkBudget,
        mapped: &dyn Fn(&File) -> Result<MappedFile, String>,
    ) -> Result<(EntryMeta, Held), Loss> {
        let Closed {
            lease,
            module,
            inspection,
        } = closed;
        let inspection = inspection.ok_or(Loss::Selection)?;
        inspection.check_owner(budget).map_err(Loss::Input)?;
        let row = self.scoped(&lease, &lease.0, req)?;
        req.check()?;
        let id = lease.0.generation;
        drop(lease);
        let row = Arc::into_inner(row).ok_or(Loss::Stale)?;
        let Source::Metered { reader, lower } = row.source else {
            return Err(Loss::Selection);
        };
        let reader = reader.into_inner().unwrap().ok_or(Loss::Stale)?;
        let stamp = reader.stamp();
        let selected = SelectedFile {
            file: reader.into_file(),
            pin: stamp.pin,
            lower,
        };
        let current = || self.table.check_job().is_ok() && (req.current)();
        let proved = pin_held_file(
            req.view,
            module,
            selected,
            mapped,
            mounts,
            budget,
            Some(HeldInspection {
                value: inspection,
                current: &current,
            }),
        );
        self.table.check_job()?;
        req.check()?;
        let ProvedEntry { file, meta } = proved.map_err(Loss::Pin)?;
        if stamp.pin != meta.pin {
            return Err(Loss::Changed);
        }
        stamp.verify(file.as_fd(), budget, &current).map_err(loss)?;
        self.file_paid(id, file, meta)
    }
}
