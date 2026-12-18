//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Script one held input under byte and work limits.

use super::{Attempt, Debit, FileBuild, Goal, Positioned, ProofSpend, Site, Stop, Work};
use crate::elf::ProofCharge as _;
use crate::ranged::request_fixture::{Model, NAMES, WANTED};

#[derive(Default, Debug, PartialEq, Eq, Clone)]
pub(super) struct Ledger {
    pub(super) calls: Vec<(Site, u64, usize)>,
    pub(super) debits: Vec<Debit>,
}

impl Ledger {
    pub(super) fn moved(&self) -> u64 {
        self.calls.iter().map(|(_, _, n)| *n as u64).sum()
    }
    pub(super) fn proof(&self) -> ProofSpend {
        let mut spend = ProofSpend::default();
        for debit in &self.debits {
            spend.charge_proof(debit.hash).unwrap();
        }
        spend
    }
}

pub(super) struct Grant {
    pub(super) ledger: Ledger,
    pub(super) moves: usize,
    pub(super) units: u64,
}

impl Grant {
    pub(super) fn full() -> Self {
        Self {
            ledger: Ledger::default(),
            moves: usize::MAX,
            units: u64::MAX,
        }
    }
}

impl Work for Grant {
    fn pay(&mut self, debit: Debit, paid: u64) -> Result<u64, Stop> {
        let due = debit.units() - paid;
        if due > 0 && self.units == 0 {
            return Err(Stop::Yield("work"));
        }
        if paid == 0 {
            self.ledger.debits.push(debit);
        }
        let grant = due.min(self.units);
        self.units -= grant;
        Ok(grant)
    }
}

pub(super) struct Reader {
    pub(super) model: Model,
    pub(super) max: usize,
    pub(super) interrupts: u32,
    pub(super) fault: Option<Result<Attempt, Stop>>,
}

impl Positioned<Grant> for Reader {
    fn once(
        &mut self,
        g: &mut Grant,
        site: Site,
        offset: u64,
        bytes: &mut [u8],
    ) -> Result<Attempt, Stop> {
        if g.moves == 0 {
            return Err(Stop::Yield("bytes"));
        }
        assert!(!bytes.is_empty());
        if self.interrupts > 0 {
            self.interrupts -= 1;
            g.ledger.calls.push((site, offset, 0));
            return Ok(Attempt::Interrupted);
        }
        if let Some(result) = self.fault.take() {
            g.ledger.calls.push((site, offset, 0));
            return result;
        }
        let n = bytes.len().min(self.max).min(g.moves);
        let at = offset as usize;
        assert!(offset + n as u64 <= self.model.length);
        if at >= self.model.data.len() {
            let index = at - self.model.name_base;
            for (i, dest) in bytes[..n].iter_mut().enumerate() {
                *dest = NAMES.get(index + i).copied().unwrap_or(0);
            }
        } else {
            bytes[..n].copy_from_slice(&self.model.data[at..at + n]);
        }
        g.moves -= n;
        g.ledger.calls.push((site, offset, n));
        Ok(Attempt::Moved(n))
    }
}

pub(super) fn open(model: Model, goal: Goal) -> (FileBuild, Reader, Grant) {
    let build = FileBuild::new(goal, WANTED, model.length, 65536, 4096);
    let r = Reader {
        model,
        max: usize::MAX,
        interrupts: 0,
        fault: None,
    };
    (build, r, Grant::full())
}
