//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! `run` stops each new program of its tree at the first file that has no
//! hooks yet, until they are set. Nothing of such a program is missing, also
//! when nobody read it: a second start of a tool is not even stopped, because
//! its files have their hooks.

use crate::{Life, UnseenPrograms};

/// How many times without the protection are told apart. After more, the last
/// one never ends.
const MAX_GAPS: usize = 1024;

/// The stops of one capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hold {
    /// This process is never stopped: the command of `run` itself.
    except: u32,
    /// Times, from and to, in which a program could use a file without hooks.
    gaps: Vec<(u64, u64)>,
    /// A copy ([`UnseenPrograms::copies_were_held`]) is no more on record.
    forgot_copy: bool,
}

impl Hold {
    /// Whether the program that the process ran last could use no file without
    /// hooks for as long as it ran. In doubt it could.
    pub(crate) fn covers(&self, pid: u32, life: &Life) -> bool {
        let start = if life.any_start { 0 } else { life.since };
        let first = life.exec.unwrap_or(start);
        let last = life.latest().unwrap_or(u64::MAX);
        let after = |at: Option<u64>| at.is_none_or(|at| life.exec.is_some_and(|exec| exec > at));
        pid != self.except
            && after(life.unhooked)
            && after(life.back)
            && !(self.gaps.iter()).any(|(from, to)| first <= *to && *from <= last)
    }

    fn is_copy(&self, pid: u32, life: &Life) -> bool {
        pid != self.except && life.exec.is_none()
    }

    /// The process goes off the record.
    pub(crate) fn forget(&mut self, pid: u32, life: &Life) {
        self.forgot_copy |= self.is_copy(pid, life);
    }

    fn is_open(&self) -> bool {
        self.gaps.last().is_some_and(|(_, to)| *to == u64::MAX)
    }
}

impl UnseenPrograms {
    /// From here on every new program but `except` is stopped until its hooks
    /// are set. To be said before any of them starts.
    pub fn new_programs_are_held(&mut self, except: u32) {
        self.hold.get_or_insert(Hold {
            except,
            gaps: Vec::new(),
            forgot_copy: false,
        });
    }

    /// From `at` on a new program can use a file without hooks and is not
    /// stopped for it.
    pub fn hold_fails(&mut self, at: u64) {
        if self.finished {
            return;
        }
        if let Some(hold) = self.hold.as_mut().filter(|hold| !hold.is_open()) {
            hold.gaps.push((at, u64::MAX));
        }
    }

    /// Since `at` every file that stops nobody has its hooks.
    pub fn hold_works_again(&mut self, at: u64) {
        if !self.finished
            && let Some(hold) = self.hold.as_mut()
            && hold.is_open()
            && hold.gaps.len() < MAX_GAPS
            && let Some((_, to)) = hold.gaps.last_mut()
        {
            *to = at;
        }
    }

    /// The stopped program of `pid` went on at `at` without all its hooks.
    pub fn went_on_unhooked(&mut self, pid: u32, at: u64) {
        if self.finished || self.hold.is_none() || self.leaves_out(pid, at, at) {
            return;
        }
        let since = self.not_before(pid);
        if let Some(index) = self.find(pid, at, None, at) {
            self.change(pid, index, |life| {
                life.unhooked = life.unhooked.max(Some(at));
                life.last = life.last.max(at);
            });
            return;
        }
        let life = Life {
            since: since.min(at),
            last: at,
            unhooked: Some(at),
            waits: Some(Some(at)),
            ..Life::default()
        };
        self.add_running(pid, at, life);
    }

    /// Whether a stopped capture had a process that started as a copy of
    /// another one and ran no program of its own (fork without exec).
    /// Nothing stops it: it has the files of the other one, hooks included,
    /// but none of the hooks that belong to one process.
    pub fn copies_were_held(&self) -> bool {
        self.hold.as_ref().is_some_and(|hold| {
            hold.forgot_copy
                || (self.lives.iter())
                    .flat_map(|(pid, lives)| lives.iter().map(move |life| (pid, life)))
                    .any(|(pid, life)| hold.is_copy(*pid, life))
        })
    }

    /// Whether the program that runs under `pid` was held so that nothing of
    /// its start is missing.
    pub fn is_held(&self, pid: u32) -> bool {
        let life = self.lives.get(&pid).and_then(|lives| lives.last());
        life.zip(self.hold.as_ref())
            .is_some_and(|(life, hold)| hold.covers(pid, life))
    }
}
