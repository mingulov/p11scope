//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scripted [`MembershipSource`](scopekit_cgroup::acquire::MembershipSource)
//! for the differential tests: a second implementation of the oracle's
//! scripted source (see `oracle/src/mem_area.rs`). The `opens`/`reads`/`peak`
//! pins inside every corpus vector prove both sides drove the same script.

// Each including binary uses a different subset of these helpers.
#![allow(dead_code)]

use scopekit_cgroup::acquire::{MembershipSource, SampleRefusal};
use std::cell::Cell;
use std::collections::VecDeque;
use std::io::{ErrorKind, Read};
use std::rc::Rc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq)]
pub enum Liveness {
    Alive,
    Exited,
    Unknown,
}

#[derive(Clone)]
pub struct Shared {
    pub cancelled: Rc<Cell<bool>>,
    pub deadline: Rc<Cell<Instant>>,
    pub liveness: Rc<Cell<Liveness>>,
    pub live: Rc<Cell<usize>>,
    pub peak: Rc<Cell<usize>>,
    pub reads: Rc<Cell<usize>>,
}

impl Shared {
    pub fn new(deadline: Instant) -> Self {
        Self {
            cancelled: Rc::new(Cell::new(false)),
            deadline: Rc::new(Cell::new(deadline)),
            liveness: Rc::new(Cell::new(Liveness::Alive)),
            live: Rc::new(Cell::new(0)),
            peak: Rc::new(Cell::new(0)),
            reads: Rc::new(Cell::new(0)),
        }
    }
}

pub enum Step {
    Data(Option<usize>),
    Eof,
    Err,
    Cancel,
    Kill,
    Poison,
}

pub fn parse_steps(spec: &str) -> VecDeque<Step> {
    spec.split(',')
        .map(|token| {
            if token == "E" {
                Step::Eof
            } else if token == "X" {
                Step::Err
            } else if token == "C" {
                Step::Cancel
            } else if token == "K" {
                Step::Kill
            } else if token == "P" {
                Step::Poison
            } else if token == "D*" {
                Step::Data(None)
            } else if let Some(n) = token.strip_prefix('D') {
                Step::Data(Some(n.parse().expect("data step")))
            } else {
                panic!("bad step {token:?}")
            }
        })
        .collect()
}

pub struct ScriptedHandle {
    shared: Shared,
    data: Vec<u8>,
    cursor: usize,
    steps: VecDeque<Step>,
}

impl Drop for ScriptedHandle {
    fn drop(&mut self) {
        self.shared.live.set(self.shared.live.get() - 1);
    }
}

impl Read for ScriptedHandle {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.steps.pop_front() {
                None => panic!("scripted handle read past its steps"),
                Some(Step::Cancel) => self.shared.cancelled.set(true),
                Some(Step::Kill) => self.shared.liveness.set(Liveness::Exited),
                Some(Step::Poison) => self.shared.liveness.set(Liveness::Unknown),
                Some(Step::Err) => {
                    self.shared.reads.set(self.shared.reads.get() + 1);
                    return Err(std::io::Error::new(ErrorKind::Other, "scripted read error"));
                }
                Some(Step::Eof) => {
                    self.shared.reads.set(self.shared.reads.get() + 1);
                    return Ok(0);
                }
                Some(Step::Data(n)) => {
                    self.shared.reads.set(self.shared.reads.get() + 1);
                    let end = match n {
                        Some(n) => (self.cursor + n).min(self.data.len()),
                        None => self.data.len(),
                    };
                    let count = end.saturating_sub(self.cursor).min(out.len());
                    out[..count].copy_from_slice(&self.data[self.cursor..self.cursor + count]);
                    self.cursor += count;
                    return Ok(count);
                }
            }
        }
    }
}

pub struct ScriptedSource {
    pub shared: Shared,
    pub scripts: VecDeque<Option<(Vec<u8>, VecDeque<Step>)>>,
    pub opens: usize,
}

impl MembershipSource for ScriptedSource {
    type Handle = ScriptedHandle;

    fn is_cancelled(&self) -> bool {
        self.shared.cancelled.get()
    }

    fn deadline(&self) -> Instant {
        self.shared.deadline.get()
    }

    fn check_original(&mut self) -> Result<(), SampleRefusal> {
        match self.shared.liveness.get() {
            Liveness::Alive => Ok(()),
            Liveness::Exited => Err(SampleRefusal::OriginalExited),
            Liveness::Unknown => Err(SampleRefusal::OriginalUnknown),
        }
    }

    fn open_membership(&mut self) -> Result<Self::Handle, SampleRefusal> {
        self.opens += 1;
        match self.scripts.pop_front() {
            Some(Some((data, steps))) => {
                self.shared.live.set(self.shared.live.get() + 1);
                let live = self.shared.live.get();
                if live > self.shared.peak.get() {
                    self.shared.peak.set(live);
                }
                Ok(ScriptedHandle {
                    shared: self.shared.clone(),
                    data,
                    cursor: 0,
                    steps,
                })
            }
            Some(None) => Err(SampleRefusal::MembershipOpenFailed),
            None => panic!("engine opened membership more often than scripted"),
        }
    }
}

pub fn parse_deadline(spec: &str) -> Instant {
    match spec {
        "far" => Instant::now() + Duration::from_secs(30),
        "past" => Instant::now() - Duration::from_secs(1),
        _ => panic!("bad deadline {spec:?}"),
    }
}

pub fn parse_liveness(spec: &str) -> Liveness {
    match spec {
        "alive" => Liveness::Alive,
        "exited" => Liveness::Exited,
        "unknown" => Liveness::Unknown,
        _ => panic!("bad liveness {spec:?}"),
    }
}
