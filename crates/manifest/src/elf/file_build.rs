//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A single open's ELF input. Range selection is shared with the
//! synchronous reader. Each transition consumes one complete range.
//! A cut retains owned bytes and progress, never a borrowed reader.

#[cfg(test)]
mod fixture;
mod names;
#[cfg(test)]
mod pairing_tests;
mod parse;
mod retained;
#[cfg(test)]
mod tests;

use super::{
    ElfSnapshot, ElfTableBounds, MAX_BOUNDED_PROOF_BYTES, ProofMeter, ProofSpend, RawScanElfFacts,
};
use crate::identity::{InspectedObject, MAX_RETAINED_OBJECT_BYTES};
use crate::io_capped::MAX_CONSECUTIVE_INTERRUPTED_READS;
pub use crate::ranged::requests::Part;
use crate::ranged::{
    RangedElf, RangedSection,
    requests::{Class, Header, Span, Tables},
};
use names::Names;
use sha2::{Digest as _, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Goal {
    Raw,
    Snapshot,
    Inspect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    Header,
    SectionZero,
    Sections,
    Programs,
    Payload(Part),
    Hash,
    Fallback,
    Name,
    Snapshot,
    Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    Read(Site),
    Interrupted(Site),
    Short(Site),
    Range(Site),
    Retention,
    Name,
    Hash,
    Format(String),
    LostInput,
    Denied(&'static str),
    Changed,
    Stamp,
    Cancelled,
}

impl From<String> for Fault {
    fn from(reason: String) -> Self {
        Self::Format(reason)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    Yield(&'static str),
    Refused(Fault),
}

impl From<Fault> for Stop {
    fn from(fault: Fault) -> Self {
        Self::Refused(fault)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    Moved(usize),
    Interrupted,
}

/// Logical table and proof debits. Physical bytes belong solely to
/// the positioned input, at the native return.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Debit {
    pub table_bytes: u64,
    pub entries: u64,
    pub walk: u64,
    pub hash: ProofSpend,
}

impl Debit {
    pub fn units(self) -> u64 {
        self.entries
            .saturating_add(self.walk)
            .saturating_add(self.hash.steps)
    }
}

/// Admit part or all of a debit. The unpaid remainder stays with
/// the build. A zero return is valid only for a zero-unit debit.
pub trait Work {
    fn pay(&mut self, debit: Debit, already_paid: u64) -> Result<u64, Stop>;
}

pub trait Positioned<W: Work> {
    /// Issue at most one positioned read. A shortfall must not
    /// synthesize a zero-length success.
    fn once(
        &mut self,
        work: &mut W,
        site: Site,
        offset: u64,
        bytes: &mut [u8],
    ) -> Result<Attempt, Stop>;
}

/// The accepted parse stays with the screen, for region work on
/// the winning open. No second read or ELF header walk is needed.
#[derive(Debug)]
pub struct Screen {
    pub facts: RawScanElfFacts,
    headers: Headers,
    pub snapshot: Option<ElfSnapshot>,
}

/// Keep the original program records (including non-LOAD claims)
/// and validated sections. Drop symbol payloads after screening.
#[derive(Debug, Default)]
struct Headers {
    programs: Vec<u8>,
    sections: Vec<RangedSection>,
}

#[derive(Debug)]
pub enum Complete {
    Screen(Screen),
    Inspected(InspectedObject),
}

pub type FileStep = Result<Complete, Stop>;

#[derive(Debug)]
enum Phase {
    Header,
    SectionZero(Class, Vec<u8>),
    Sections(Header),
    Programs(Header, Vec<RangedSection>),
    Payload(Box<Tables>, Span),
    Hash(Box<RangedElf>, u64),
    Whole,
    ParseSnapshot(Vec<u8>),
    ParsePin(Vec<u8>),
    Prefix,
    Name(Vec<u8>),
    Finish(Box<Result<Complete, Fault>>),
    Done,
}

#[derive(Debug, Default)]
struct Piece {
    site: Option<Site>,
    offset: u64,
    len: usize,
    data: Vec<u8>,
    interrupted: u32,
}

#[derive(Debug)]
pub struct FileBuild {
    goal: Goal,
    wanted: Vec<&'static str>,
    length: u64,
    window: u64,
    retention: u64,
    phase: Phase,
    piece: Piece,
    names: Names,
    headers: Headers,
    hash: Option<Sha256>,
    digest_bytes: u64,
    meter: ProofMeter,
    moved: u64,
    entries: u64,
    debit: Debit,
    paid: u64,
}

impl FileBuild {
    /// The caller obtained length from the same held file. The raw
    /// retention is the bounded-proof ceiling, independent of the
    /// caller's remaining window. Whole reads keep their own bound.
    pub fn new(
        goal: Goal,
        wanted: &[&'static str],
        length: u64,
        window: u64,
        retention: u64,
    ) -> Self {
        let mut build = Self {
            goal,
            wanted: wanted.to_vec(),
            length,
            window,
            retention: retention.min(MAX_BOUNDED_PROOF_BYTES),
            phase: Phase::Done,
            piece: Piece::default(),
            names: Names::default(),
            headers: Headers::default(),
            hash: (goal == Goal::Inspect).then(Sha256::new),
            digest_bytes: 0,
            meter: ProofMeter::fresh(),
            moved: 0,
            entries: 0,
            debit: Debit::default(),
            paid: 0,
        };
        let request = match goal {
            Goal::Raw => build.need(Phase::Header, Site::Header, 0, length.min(64)),
            Goal::Snapshot | Goal::Inspect => {
                let site = if goal == Goal::Inspect {
                    Site::Digest
                } else {
                    Site::Snapshot
                };
                build.need(Phase::Whole, site, 0, length.min(MAX_RETAINED_OBJECT_BYTES))
            }
        };
        if let Err(fault) = request {
            build.finish(Err(fault));
        }
        build
    }

    pub fn goal(&self) -> Goal {
        self.goal
    }
    pub fn length(&self) -> u64 {
        self.length
    }
    pub fn moved(&self) -> u64 {
        self.moved
    }
    pub fn proof(&self) -> ProofSpend {
        self.meter.spend()
    }
    pub fn next_read(&self) -> Option<(Site, u64)> {
        self.piece
            .site
            .map(|site| (site, self.piece.offset + self.piece.data.len() as u64))
    }

    fn need(&mut self, next: Phase, site: Site, offset: u64, size: u64) -> Result<(), Fault> {
        if size != 0 && offset.checked_add(size).is_none_or(|end| end > self.length) {
            return Err(Fault::Range(site));
        }
        let len = usize::try_from(size).map_err(|_| Fault::Range(site))?;
        self.piece = Piece {
            site: Some(site),
            offset,
            len,
            ..Piece::default()
        };
        self.phase = next;
        Ok(())
    }

    fn tables(&mut self, bounds: ElfTableBounds) {
        self.entries = bounds.table_entries();
        self.debit.entries = self.entries;
        self.debit.table_bytes = bounds.table_bytes();
    }

    fn screen(&mut self, facts: RawScanElfFacts, snapshot: Option<ElfSnapshot>) {
        let headers = std::mem::take(&mut self.headers);
        self.finish(Ok(Complete::Screen(Screen {
            facts,
            headers,
            snapshot,
        })));
    }

    fn finish(&mut self, result: Result<Complete, Fault>) {
        self.names = Names::default();
        self.headers = Headers::default();
        if let Ok(Complete::Screen(ref screen)) = result {
            self.debit.walk = screen.facts.work_units.saturating_sub(self.entries);
        }
        self.phase = Phase::Finish(Box::new(result));
    }

    pub fn advance<W: Work>(&mut self, input: &mut impl Positioned<W>, work: &mut W) -> FileStep {
        if matches!(self.phase, Phase::Done) {
            return Err(Fault::LostInput.into());
        }
        let step = self.run(input, work);
        if matches!(step, Err(Stop::Refused(_))) {
            self.phase = Phase::Done;
            self.piece = Piece::default();
            self.names = Names::default();
            self.headers = Headers::default();
        }
        step
    }

    fn run<W: Work>(&mut self, input: &mut impl Positioned<W>, work: &mut W) -> FileStep {
        let mut scratch = Vec::new();
        loop {
            while self.debit != Debit::default() {
                let grant = work.pay(self.debit, self.paid)?;
                let due = self.debit.units() - self.paid;
                if grant > due || (grant == 0 && due != 0) {
                    return Err(Fault::LostInput.into());
                }
                if grant == due {
                    self.debit = Debit::default();
                    self.paid = 0;
                } else {
                    self.paid += grant;
                }
            }
            if let Some(site) = self.piece.site {
                self.fill(site, input, work, &mut scratch)?;
            }
            let piece = std::mem::take(&mut self.piece);
            let phase = std::mem::replace(&mut self.phase, Phase::Done);
            let before = self.meter.spend();
            match phase {
                Phase::Finish(result) => return (*result).map_err(Stop::Refused),
                Phase::Done => return Err(Fault::LostInput.into()),
                phase => {
                    if let Err(fault) = self.consume(phase, piece.data) {
                        self.finish(Err(fault));
                    }
                }
            }
            // Settle a refusal and a decline just like a successful
            // walk. A declined proof must pay before fallback can run.
            let after = self.meter.spend();
            self.debit.hash = ProofSpend {
                bytes: after.bytes - before.bytes,
                steps: after.steps - before.steps,
                exhausted: after.exhausted,
            };
        }
    }

    fn fill<W: Work>(
        &mut self,
        site: Site,
        input: &mut impl Positioned<W>,
        work: &mut W,
        scratch: &mut Vec<u8>,
    ) -> Result<(), Stop> {
        let piece = &mut self.piece;
        if site == Site::Digest
            && (self.hash.is_none()
                || self.digest_bytes != piece.data.len() as u64
                || self.digest_bytes != self.moved)
        {
            return Err(Fault::LostInput.into());
        }
        while piece.data.len() < piece.len {
            let at = piece.offset + piece.data.len() as u64;
            let want = (piece.len - piece.data.len()).min(1024 * 1024);
            scratch.resize(want, 0);
            let got = match input.once(work, site, at, scratch)? {
                Attempt::Interrupted => {
                    piece.interrupted += 1;
                    if piece.interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                        return Err(Fault::Interrupted(site).into());
                    }
                    continue;
                }
                Attempt::Moved(0) => return Err(Fault::Short(site).into()),
                Attempt::Moved(n) if n > want => return Err(Fault::Read(site).into()),
                Attempt::Moved(n) => n,
            };
            piece.interrupted = 0;
            self.moved = self
                .moved
                .checked_add(got as u64)
                .ok_or(Fault::Range(site))?;
            piece.data.try_reserve(got).map_err(|_| Fault::Retention)?;
            piece.data.extend_from_slice(&scratch[..got]);
            if let Some(hash) = &mut self.hash {
                hash.update(&scratch[..got]);
                self.digest_bytes += got as u64;
            }
        }
        Ok(())
    }
}
