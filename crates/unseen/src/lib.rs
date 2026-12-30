//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The programs that ran without being read, for every command: `profile`,
//! `trace`, `run` and `inventory` fill the same book and print its text.
//!
//! A caller reports facts with their times: a list of the processes that run,
//! a process that started, was read or ended. Only the book judges. A process
//! counts once, whichever fact comes first, and it is unread when nobody read
//! the program that it ran last.

mod helpers;
mod hold;

pub use helpers::{child_collected, helper_forked, is_helper};
use hold::Hold;
use std::collections::{BTreeMap, BTreeSet};

/// How many ended processes are remembered. When more end between two lists,
/// one that nobody had seen before is counted as not tracked.
pub const MAX_UNSEEN: usize = 4096;

/// How many running processes are remembered. Others are not tracked.
const MAX_RUNNING: usize = 65_536;

/// The name of the row that carries [`Unseen::text`].
pub const UNSEEN_PROGRAMS_SUBJECT: &str = "programs not read, calls may be missing";

/// The name of the row that carries [`ended_after_read_text`].
pub const ENDED_PROGRAMS_SUBJECT: &str =
    "programs that ended, libraries loaded last may be missing";

/// Why a report is not whole although each of these programs was read.
pub fn ended_after_read_text(programs: u64) -> String {
    let programs = match programs {
        1 => "1 program ended".to_string(),
        programs => format!("{programs} programs ended"),
    };
    format!("{programs}; a library that it loaded after p11scope's last look is not listed")
}

/// The name of the row that carries [`loaded_last_text`].
pub const LOADED_LAST_SUBJECT: &str = "libraries loaded after the last look";

/// Why a report is not whole although these programs were read and still run.
pub fn loaded_last_text(programs: u64) -> String {
    let programs = match programs {
        1 => "1 program".to_string(),
        programs => format!("{programs} programs"),
    };
    format!(
        "{programs} loaded or unloaded a library after p11scope's last look; what came is not listed"
    )
}

/// How many process numbers are kept of each kind, and how many the text says.
const PIDS_KEPT: usize = 1024;
const PIDS_SHOWN: usize = 10;

/// Programs of one kind: all are counted, the first ones also by number, with
/// how many had that number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Counted {
    count: u64,
    pids: BTreeMap<u32, u64>,
}

impl Counted {
    fn add(&mut self, pid: u32) {
        self.count = self.count.saturating_add(1);
        if self.pids.len() < PIDS_KEPT || self.pids.contains_key(&pid) {
            *self.pids.entry(pid).or_default() += 1;
        }
    }

    fn take_back(&mut self, pid: u32) {
        self.count = self.count.saturating_sub(1);
        if let Some(programs) = self.pids.get_mut(&pid) {
            *programs -= 1;
            if *programs == 0 {
                self.pids.remove(&pid);
            }
        }
    }

    /// ` (pids a, b, and 7 more)`: the first ten numbers, so that a storm of
    /// processes cannot flood a report. Empty when no number is known.
    fn numbers(&self) -> String {
        let shown: Vec<String> = (self.pids.keys().take(PIDS_SHOWN))
            .map(u32::to_string)
            .collect();
        if shown.is_empty() {
            return String::new();
        }
        let more = match self.count.saturating_sub(shown.len() as u64) {
            0 => String::new(),
            more => format!(", and {more} more"),
        };
        format!(" (pids {}{more})", shown.join(", "))
    }

    fn pids(&self) -> Vec<u32> {
        self.pids.keys().copied().collect()
    }
}

/// What a report says about the programs that nobody read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unseen {
    /// They ended before they were read.
    ended_unread: Counted,
    /// They still ran at the end of the capture and were not read.
    alive_at_end: Counted,
    /// Programs that found no room in the book, and ends whose time is not
    /// known. An upper limit: one of them can count twice or be read later.
    not_tracked: u64,
}

impl Unseen {
    pub fn total(&self) -> u64 {
        (self.ended_unread.count)
            .saturating_add(self.alive_at_end.count)
            .saturating_add(self.not_tracked)
    }

    /// The one text of all commands; `None` when every program was read.
    pub fn text(&self) -> Option<String> {
        let programs = |count: u64| match count {
            1 => "1 program".to_string(),
            count => format!("{count} programs"),
        };
        let mut parts = Vec::new();
        if self.ended_unread.count > 0 {
            parts.push(format!(
                "{} ended before p11scope could read {}{}",
                programs(self.ended_unread.count),
                if self.ended_unread.count == 1 {
                    "it"
                } else {
                    "them"
                },
                self.ended_unread.numbers()
            ));
        }
        if self.alive_at_end.count > 0 {
            parts.push(format!(
                "{} still ran unread at the end{}",
                programs(self.alive_at_end.count),
                self.alive_at_end.numbers()
            ));
        }
        if self.not_tracked > 0 {
            parts.push(format!(
                "up to {} could not be followed",
                programs(self.not_tracked)
            ));
        }
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    /// The same facts for the JSON reports of `profile`, `trace` and `run`.
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "ended_unread": self.ended_unread.count,
            "ended_unread_pids": self.ended_unread.pids(),
            "alive_at_end": self.alive_at_end.count,
            "alive_at_end_pids": self.alive_at_end.pids(),
            "not_tracked": self.not_tracked,
        })
    }

    /// A report of these programs.
    pub fn new(ended: &[u32], alive: &[u32], not_tracked: u64) -> Self {
        let mut unseen = Self {
            not_tracked,
            ..Self::default()
        };
        ended.iter().for_each(|pid| unseen.ended_unread.add(*pid));
        alive.iter().for_each(|pid| unseen.alive_at_end.add(*pid));
        unseen
    }

    /// Counts an unread process, or takes it back. One that runs counts only
    /// once the capture is `finished`.
    fn count(&mut self, pid: u32, is_over: bool, finished: bool, add: bool) {
        let kind = match is_over {
            true => &mut self.ended_unread,
            false if finished => &mut self.alive_at_end,
            false => return,
        };
        if add {
            kind.add(pid);
        } else {
            kind.take_back(pid);
        }
    }
}

/// When a process started: `/proc` counts clock ticks, records count
/// nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Born {
    /// The start time in `/proc`. With the number it names one process.
    pub ticks: u64,
    /// On the clock of the kernel's records it did not start before this;
    /// `None` when the clocks cannot be compared.
    pub not_before: Option<u64>,
}

/// What is known of one process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Life {
    ticks: Option<u64>,
    /// It did not start before this.
    since: u64,
    /// Nothing says when it started: only its end was told, after a list that
    /// began later. `since` then only puts it in order.
    any_start: bool,
    /// The last time it was known to run.
    last: u64,
    /// The last start of another program in it (exec).
    exec: Option<u64>,
    /// It was seen again at this time after it had left what the lists cover.
    /// Outside it can have started another program.
    back: Option<u64>,
    /// The last time it was read.
    read: Option<u64>,
    /// It went on at this time although hooks were missing ([`Hold`]).
    unhooked: Option<u64>,
    /// The kernel recorded the end of its main thread. Other threads can go
    /// on.
    end: Option<u64>,
    /// It was gone at this time; the kernel's record can still come.
    gone: Option<u64>,
    /// It waits to be read, first seen at this time (`None`: no clock).
    waits: Option<Option<u64>>,
    /// It runs, but outside of what the last list covers.
    left: bool,
}

impl Life {
    /// The one rule: nobody read the program that the process ran last.
    fn unread(&self) -> bool {
        self.read
            .is_none_or(|read| self.exec.max(self.back) > Some(read))
    }

    fn gone_by(&mut self, at: u64) {
        self.gone.get_or_insert(at);
    }

    /// The same process was seen at `at`, so it was not gone before.
    fn seen_at(&mut self, at: u64) {
        if self.left || self.gone.is_some_and(|gone| at > gone) {
            self.back = self.back.max(Some(at));
        }
        self.gone = self.gone.filter(|gone| at <= *gone);
        self.left = false;
    }

    /// When it ended, at the latest; `None` while it runs.
    fn latest(&self) -> Option<u64> {
        self.end.or(self.gone)
    }

    fn is_over(&self) -> bool {
        self.latest().is_some()
    }

    fn is_waiting(&self) -> bool {
        self.waits.is_some() && !self.is_over() && !self.left
    }
}

/// What a recorded end meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The program was read.
    Read,
    /// Nobody had read it. `waited`: it was known before its end.
    Unread { waited: bool },
    /// Nobody had read it, and nothing of it is missing: it was stopped until
    /// its hooks were set.
    Held { waited: bool },
    /// The process is none that this book is about.
    NotAsked,
    /// The same record came before.
    Repeated,
    /// No room: counted as not tracked.
    NoRoom,
}

/// The one book of the programs that ran without being read. A caller reports
/// what it saw, in any order; the book says what that means.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnseenPrograms {
    /// The processes that had each number, the oldest first.
    lives: BTreeMap<u32, Vec<Life>>,
    open: usize,
    ended: usize,
    /// Running processes that found no room and are counted as not tracked.
    no_room: BTreeSet<u32>,
    /// Processes that ended and were let go to keep the limit, and when at the
    /// latest. A record of that end says nothing new.
    let_go: BTreeMap<u32, u64>,
    /// Processes forgotten after a list missed them and before the kernel's
    /// record of their end was read, and when they were gone at the latest.
    /// Each is kept until that record comes: it says nothing new.
    awaited: BTreeMap<u32, u64>,
    /// Every process of the last list, with the start of the last whole list
    /// before it was first named: it is not older. 0 when there was none.
    listed_since: BTreeMap<u32, u64>,
    /// Start of the last whole list. Only such a list says who did not run.
    last_whole: u64,
    /// Start of the last list; the inner `None`: no clock.
    last_list: Option<Option<u64>>,
    /// Start of the list before that one.
    list_before: u64,
    /// The capture follows only the process that has this number first.
    only: Option<u32>,
    /// New programs are stopped until their hooks are set.
    hold: Option<Hold>,
    /// Start of the list after which no more room can be found.
    cleaned_at: Option<u64>,
    overflow: bool,
    overflow_said: bool,
    finished: bool,
    seen: Unseen,
    /// Programs that were read and ended later.
    ended_after_read: u64,
}

impl UnseenPrograms {
    /// The book of a capture that follows one process, or everybody it sees.
    pub fn about(only: Option<u32>) -> Self {
        Self {
            only,
            ..Self::default()
        }
    }

    /// What the report says.
    pub fn report(&self) -> &Unseen {
        &self.seen
    }

    /// How many programs were read and ended later: who only looks from time to
    /// time does not know what they loaded after the last look.
    pub fn ended_after_read(&self) -> u64 {
        self.ended_after_read
    }

    /// Whether a list was made.
    pub fn has_list(&self) -> bool {
        self.last_list.is_some()
    }

    /// Whether [`Self::finish`] was called.
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Whether something was forgotten, so that one program can count twice.
    pub fn overflowed(&self) -> bool {
        self.overflow
    }

    /// The same, `true` only once.
    pub fn new_overflow(&mut self) -> bool {
        self.overflow && !std::mem::replace(&mut self.overflow_said, true)
    }

    /// When `pid` was first seen, from then until it is read or off the list.
    pub fn first_seen(&self, pid: u32) -> Option<Option<u64>> {
        self.lives.get(&pid)?.last()?.waits
    }

    /// The programs that run and wait to be read, with the time they were
    /// first seen.
    pub fn waiting(&self) -> impl Iterator<Item = (u32, Option<u64>)> + '_ {
        self.lives.iter().filter_map(|(pid, lives)| {
            let life = lives.last().filter(|life| life.is_waiting())?;
            Some((*pid, life.waits?))
        })
    }

    /// Whether anything is known of a process with this number.
    pub fn is_known(&self, pid: u32) -> bool {
        self.lives.contains_key(&pid)
    }

    pub fn waits(&self, pid: u32) -> bool {
        let life = self.lives.get(&pid).and_then(|lives| lives.last());
        life.is_some_and(Life::is_waiting)
    }

    /// Whether every process that was seen to start was read or is off the
    /// list.
    pub fn none_seen(&self) -> bool {
        !(self.lives.values().flatten()).any(|life| life.waits.is_some() && !life.left)
    }

    /// Whether the end of an unread program with this number is on record,
    /// `since` that time.
    pub fn has_unread_end(&self, pid: u32, since: u64) -> bool {
        (self.lives.get(&pid).into_iter().flatten())
            .any(|life| self.is_missed(pid, life) && life.end.is_some_and(|end| end >= since))
    }

    /// The processes on record and the bytes of one.
    pub fn retained(&self) -> (usize, usize) {
        (self.open + self.ended, size_of::<(u32, Vec<Life>, Life)>())
    }

    /// The process that has the number now did not start before this.
    fn not_before(&self, pid: u32) -> u64 {
        let listed = self.listed_since.get(&pid).copied();
        listed.unwrap_or(self.last_whole)
    }

    /// The one place that says whom the book leaves out: everybody but the
    /// process that the capture follows, and p11scope's own helpers. The fact
    /// is of some moment between `from` and `to`, so a helper that ended in
    /// between is known too.
    fn leaves_out(&self, pid: u32, from: u64, to: u64) -> bool {
        self.only.is_some_and(|only| only != pid) || helpers::was_helper(pid, from, to)
    }

    /// The same for a kernel record told at `at`. When that is not its own
    /// time (`exact`), it can lie as far back as the list before the last.
    fn leaves_out_record(&self, pid: u32, at: u64, exact: bool) -> bool {
        let from = if exact { at } else { self.list_before.min(at) };
        self.leaves_out(pid, from, at)
    }

    /// Nobody read what the process ran last, and something can be missing.
    fn is_missed(&self, pid: u32, life: &Life) -> bool {
        life.unread() && !(self.hold.as_ref()).is_some_and(|hold| hold.covers(pid, life))
    }

    /// Which process a fact of `at` belongs to. It did not start before
    /// `since`. An equal start time names it; only without one do the times
    /// have to tell.
    fn find(&self, pid: u32, at: u64, born: Option<Born>, since: u64) -> Option<usize> {
        let lives = self.lives.get(&pid)?;
        let ticks = born.map(|born| born.ticks);
        let same = |life: &Life| ticks.is_some() && life.ticks == ticks;
        if let Some(index) = lives.iter().rposition(same) {
            return Some(index);
        }
        lives.iter().rposition(|life| {
            if ticks.is_some() && life.ticks.is_some() {
                return false;
            }
            match life.latest() {
                // Its main thread ended, others can go on until it is gone.
                Some(end) => {
                    (life.gone.is_none() && since <= end) || (life.since..=end).contains(&at)
                }
                // One that started after this was last seen is another.
                None => {
                    let started = born.and_then(|born| born.not_before);
                    life.since <= at && started.is_none_or(|started| started <= life.last)
                }
            }
        })
    }

    /// Changes one process and what the report says of it. The one place where
    /// a process on record becomes an ended one, so the limit of these is kept
    /// here: without room it is let go, and counts as not tracked.
    fn change(&mut self, pid: u32, index: usize, change: impl FnOnce(&mut Life)) {
        let Some(life) = (self.lives.get_mut(&pid)).and_then(|lives| lives.get_mut(index)) else {
            return;
        };
        let before = life.clone();
        change(life);
        let after = life.clone();
        self.count_ended_after_read(&before, &after);
        let was = (self.is_missed(pid, &before)).then_some(before.is_over());
        let is = (self.is_missed(pid, &after)).then_some(after.is_over());
        match (before.is_over(), after.is_over()) {
            (false, true) => (self.open, self.ended) = (self.open - 1, self.ended + 1),
            (true, false) => (self.open, self.ended) = (self.open + 1, self.ended - 1),
            _ => {}
        }
        if let Some(is_over) = was {
            self.seen.count(pid, is_over, self.finished, false);
        }
        if self.ended > MAX_UNSEEN && !before.is_over() {
            self.let_go(pid, index, is.is_some());
            return;
        }
        if let Some(is_over) = is {
            self.seen.count(pid, is_over, self.finished, true);
        }
    }

    /// A read program ends with its process, or when the process starts another
    /// one.
    fn count_ended_after_read(&mut self, before: &Life, after: &Life) {
        let ended = |life: &Life| life.is_over() && !life.unread();
        let replaced = !before.unread() && after.exec > before.exec && after.exec > after.read;
        let count = &mut self.ended_after_read;
        match (ended(before), ended(after)) {
            (false, true) => *count = count.saturating_add(1),
            (true, false) => *count = count.saturating_sub(1),
            _ => {}
        }
        if replaced && !before.is_over() {
            *count = count.saturating_add(1);
        }
    }

    /// Forgets a process that just ended, because there is no room for it.
    fn let_go(&mut self, pid: u32, index: usize, missed: bool) {
        let Some(lives) = self.lives.get_mut(&pid) else {
            return;
        };
        let life = lives.remove(index);
        if lives.is_empty() {
            self.lives.remove(&pid);
        }
        self.ended -= 1;
        if let Some(hold) = &mut self.hold {
            hold.forget(pid, &life);
        }
        if missed {
            self.overflow = true;
            self.note_end_without_time();
        }
        let_go(&mut self.let_go, pid, life.latest().unwrap_or(0));
    }

    /// One more process under `pid`, known by a fact of `at`: the one before
    /// it has ended. In a capture of one process that other one does not
    /// count.
    fn add(&mut self, pid: u32, at: u64, mut life: Life) {
        if self.only.is_some() && self.lives.contains_key(&pid) {
            return;
        }
        let lives = self.lives.entry(pid).or_default();
        if life.ticks.is_none() {
            let ends = lives.iter().filter_map(Life::latest);
            let before = ends.filter(|end| *end < at).max();
            life.since = life.since.max(before.unwrap_or(0));
        }
        let since = life.since;
        let index = lives.partition_point(|other| other.since <= since);
        let next = lives.get(index).map(|next| next.since);
        if life.is_over() {
            self.ended += 1;
        } else {
            self.open += 1;
        }
        let is_over = life.is_over();
        lives.insert(index, life);
        if self.is_missed(pid, &self.lives[&pid][index]) {
            self.seen.count(pid, is_over, self.finished, true);
        }
        // The later one first: a change can take its process off the record.
        if let Some(next) = next {
            self.change(pid, index, |life| life.gone_by(next));
        }
        if let Some(before) = index.checked_sub(1) {
            self.change(pid, before, |life| life.gone_by(since));
        }
    }

    /// [`Self::add`] for a process that runs. `false` when there is no room:
    /// then it is counted as not tracked, once.
    fn add_running(&mut self, pid: u32, at: u64, life: Life) -> bool {
        if self.open < MAX_RUNNING {
            self.has_room_after_all(pid);
            self.add(pid, at, life);
            return true;
        }
        if self.no_room.insert(pid) {
            self.note_end_without_time();
        }
        false
    }

    fn has_room_after_all(&mut self, pid: u32) {
        if self.no_room.remove(&pid) {
            self.seen.not_tracked = self.seen.not_tracked.saturating_sub(1);
        }
    }

    /// The process runs and is not read yet. `false` when there is no room.
    pub fn arrived(&mut self, pid: u32, now: Option<u64>, born: Option<Born>) -> bool {
        if self.finished {
            return true;
        }
        let ticks = born.map(|born| born.ticks);
        let started = born.and_then(|born| born.not_before);
        let since = started.unwrap_or(self.not_before(pid));
        let last = now.unwrap_or(u64::MAX);
        if self.leaves_out(pid, since, u64::MAX) {
            return true;
        }
        if let Some(index) = self.find(pid, last, born, since) {
            self.change(pid, index, |life| {
                life.waits.get_or_insert(now);
                life.ticks = life.ticks.or(ticks);
                life.seen_at(last);
            });
            return true;
        }
        let life = Life {
            ticks,
            since,
            last,
            waits: Some(now),
            ..Life::default()
        };
        self.add_running(pid, last, life)
    }

    /// The process started another program (exec) at `at`. `exact`: this is
    /// the time of the kernel's record. If not, it is only not later.
    pub fn started(&mut self, pid: u32, at: u64, exact: bool) {
        if self.finished || self.leaves_out_record(pid, at, exact) {
            return;
        }
        if self.awaited.get(&pid).is_some_and(|gone| at <= *gone) {
            return;
        }
        let not_before = self.not_before(pid);
        let since = if exact { at } else { not_before };
        if let Some(index) = self.find(pid, at, None, since) {
            self.change(pid, index, |life| {
                life.exec = life.exec.max(Some(at));
                life.last = life.last.max(at);
                if life.unread() && !life.is_over() {
                    life.waits.get_or_insert(Some(at));
                }
            });
            return;
        }
        let life = Life {
            since: not_before.min(at),
            last: at,
            exec: Some(at),
            waits: Some(Some(at)),
            ..Life::default()
        };
        self.add_running(pid, at, life);
    }

    /// The process was read at `at`: what it ran then needs no more.
    pub fn read(&mut self, pid: u32, at: u64, born: Option<Born>) {
        self.has_room_after_all(pid);
        let ticks = born.map(|born| born.ticks);
        // Without a start time an older end is that of another process.
        let since = born.and_then(|born| born.not_before).unwrap_or(at);
        let Some(index) = self.find(pid, at, born, since) else {
            // Without room it is not known as read: the last list names it.
            if self.open < MAX_RUNNING {
                let life = Life {
                    ticks,
                    since,
                    last: at,
                    read: Some(at),
                    ..Life::default()
                };
                self.add(pid, at, life);
            }
            return;
        };
        self.change(pid, index, |life| {
            life.ticks = life.ticks.or(ticks);
            life.read = life.read.max(Some(at));
            life.last = life.last.max(at);
            life.seen_at(at);
            if !life.unread() {
                life.waits = None;
            }
        });
    }

    /// The kernel recorded at `at` the end of the main thread of `pid`.
    /// `exact` as in [`Self::started`]. `in_hand` names the processes of which
    /// records can come again; it is asked when old ends have to make room.
    pub fn ended(
        &mut self,
        pid: u32,
        at: u64,
        exact: bool,
        in_hand: impl FnOnce() -> BTreeSet<u32>,
    ) -> Ended {
        if self.leaves_out_record(pid, at, exact) {
            return Ended::NotAsked;
        }
        let lives = self.lives.get(&pid).map_or(&[][..], Vec::as_slice);
        if lives.iter().any(|life| life.end == Some(at)) {
            return Ended::Repeated;
        }
        if self.awaited.get(&pid).is_some_and(|gone| at <= *gone) {
            self.awaited.remove(&pid);
            return Ended::Repeated;
        }
        let Some(index) = self.ends_at(pid, at) else {
            if self.only.is_some() && !lives.is_empty() {
                return Ended::NotAsked;
            }
            // It ran or ended without room and is counted.
            if self.no_room.remove(&pid) || self.let_go.get(&pid).is_some_and(|end| at <= *end) {
                return Ended::NoRoom;
            }
            self.make_room(1, in_hand);
            if self.ended >= MAX_UNSEEN {
                self.overflow = true;
                self.note_end_without_time();
                return Ended::NoRoom;
            }
            // A limit after the end is that of a later process.
            let not_before = self.not_before(pid);
            let life = Life {
                since: not_before.min(at),
                any_start: not_before > at,
                end: Some(at),
                ..Life::default()
            };
            let verdict = self.verdict(pid, &life, false);
            self.add(pid, at, life);
            return verdict;
        };
        if !lives[index].is_over() {
            self.make_room(1, in_hand);
        }
        // Old ends that made room can have been in front of it.
        let Some(index) = self.ends_at(pid, at) else {
            return Ended::NoRoom;
        };
        let mut life = self.lives[&pid][index].clone();
        life.end = Some(at);
        let verdict = self.verdict(pid, &life, true);
        self.change(pid, index, |life| life.end = Some(at));
        let kept = (self.lives.get(&pid)).is_some_and(|lives| lives.contains(&life));
        match verdict {
            Ended::Unread { .. } if !kept => Ended::NoRoom,
            verdict => verdict,
        }
    }

    /// The process under `pid` whose end a record of `at` can be.
    fn ends_at(&self, pid: u32, at: u64) -> Option<usize> {
        self.lives.get(&pid)?.iter().rposition(|life| {
            life.since <= at && life.end.is_none() && life.gone.is_none_or(|gone| at <= gone)
        })
    }

    /// What the end of `life` meant. `known`: the process was, before its end.
    fn verdict(&self, pid: u32, life: &Life, known: bool) -> Ended {
        if !life.unread() {
            return Ended::Read;
        }
        let waited = known && life.waits.is_some();
        if self.is_missed(pid, life) {
            Ended::Unread { waited }
        } else {
            Ended::Held { waited }
        }
    }

    /// Another row of the report names the process.
    pub fn has_own_row(&mut self, pid: u32, at: u64, born: Option<Born>) {
        self.read(pid, at, born);
    }

    /// Another row of the report names what the process ran last.
    pub fn last_has_own_row(&mut self, pid: u32) {
        let Some(last) = (self.lives.get(&pid)).and_then(|lives| lives.len().checked_sub(1)) else {
            return;
        };
        self.change(pid, last, |life| {
            life.read = life.read.max(life.exec).max(life.back).or(Some(life.since));
            life.waits = None;
        });
    }

    /// An end whose time could not be read: the count may be too low.
    pub fn note_end_without_time(&mut self) {
        self.seen.not_tracked = self.seen.not_tracked.saturating_add(1);
    }

    /// The process was gone at `at`, or the caller lost sight of it: an end
    /// after that is another's, unless this one is seen again. `false` when it
    /// did not wait to be read. `in_hand` as in [`Self::ended`].
    pub fn found_gone(
        &mut self,
        pid: u32,
        at: u64,
        born: Option<Born>,
        in_hand: impl FnOnce() -> BTreeSet<u32>,
    ) -> bool {
        if self.lives.contains_key(&pid) {
            self.make_room(1, in_hand);
        }
        let Some(lives) = self.lives.get(&pid) else {
            return false;
        };
        let ticks = born.map(|born| born.ticks);
        let same = |life: &Life| ticks.is_none() || life.ticks.is_none() || life.ticks == ticks;
        let Some(index) = lives.iter().rposition(same) else {
            return false;
        };
        let waited = lives[index].waits.is_some();
        self.change(pid, index, |life| life.gone_by(at));
        waited
    }

    /// A list made between `start` and `end` names exactly `live`; only when
    /// it is `whole` did a running process that it lacks leave. `runs`
    /// looks at one process: `None` when it is gone. Who is not on the list
    /// and gone has ended, unless it was seen after the list began; who still
    /// runs left what the list covers. `in_hand` as in [`Self::ended`].
    pub fn listed(
        &mut self,
        live: &BTreeSet<u32>,
        start: Option<u64>,
        end: Option<u64>,
        whole: bool,
        runs: impl Fn(u32) -> Option<Option<Born>>,
        in_hand: impl FnOnce() -> BTreeSet<u32>,
    ) {
        let previous = self.last_list.replace(start).flatten().unwrap_or(0);
        self.list_before = previous;
        // One without room that left can still have its end told.
        if whole {
            let at = end.unwrap_or(0);
            let ends = &mut self.let_go;
            self.no_room.retain(|pid| {
                let listed = live.contains(pid);
                if !listed {
                    let_go(ends, *pid, at);
                }
                listed
            });
        }
        // Records come late, by more than two lists too: ends are forgotten
        // only when they are many.
        if self.let_go.len() > MAX_RUNNING / 2 {
            self.let_go.retain(|_, end| *end >= previous);
        }
        // A part of a list does not say who left, unless it has to make room.
        if whole || self.listed_since.len() > MAX_RUNNING {
            self.listed_since.retain(|pid, _| live.contains(pid));
        }
        for pid in live {
            self.listed_since.entry(*pid).or_insert(self.last_whole);
        }
        if whole {
            self.last_whole = start.unwrap_or(0);
        }
        let left = (self.lives.iter()).filter(|(pid, lives)| {
            !live.contains(pid) && lives.last().is_some_and(|life| !life.is_over())
        });
        self.make_room(left.count(), in_hand);
        let absent: Vec<(u32, usize)> = (self.lives.iter())
            .filter(|(pid, _)| !live.contains(pid))
            .filter_map(|(pid, lives)| Some((*pid, lives.len() - 1, lives.last()?)))
            .filter(|(_, _, life)| start.is_none_or(|start| life.last <= start))
            .filter(|(_, _, life)| !life.is_over() || life.waits.is_some())
            .map(|(pid, last, _)| (pid, last))
            .collect();
        for (pid, index) in absent {
            let life = &self.lives[&pid][index];
            let gone = life.is_over() || !still_runs(life, runs(pid));
            self.change(pid, index, |life| {
                if gone {
                    life.gone_by(end.unwrap_or(u64::MAX).max(life.last));
                    life.waits = None;
                }
                life.left = !gone && (whole || life.left);
            });
        }
    }

    /// Forgets old ends when there is no room for `more` ended processes.
    fn make_room(&mut self, more: usize, in_hand: impl FnOnce() -> BTreeSet<u32>) {
        if self.ended.saturating_add(more) > MAX_UNSEEN {
            self.forget_old_ends(in_hand);
        }
    }

    /// Forgets the ends that lie before every process that can still be seen
    /// under the number. An end that a list saw first is noted as awaited.
    fn forget_old_ends(&mut self, in_hand: impl FnOnce() -> BTreeSet<u32>) {
        let Some(last) = self.last_list.flatten() else {
            return;
        };
        if self.cleaned_at == Some(last) {
            return;
        }
        let in_hand = in_hand();
        let (listed, ended) = (&self.listed_since, &mut self.ended);
        let (overflow, awaited) = (&mut self.overflow, &mut self.awaited);
        let hold = &mut self.hold;
        self.lives.retain(|pid, lives| {
            let since = listed.get(pid).copied().unwrap_or(last);
            lives.retain(|life| {
                let old = life.latest().is_some_and(|end| end < since);
                if !old || in_hand.contains(pid) {
                    return true;
                }
                *ended -= 1;
                if let Some(hold) = hold {
                    hold.forget(*pid, life);
                }
                // The record of this end can still be on its way.
                if life.end.is_none() {
                    if awaited.len() < MAX_RUNNING || awaited.contains_key(pid) {
                        let gone = awaited.entry(*pid).or_default();
                        *gone = (*gone).max(life.latest().unwrap_or(0));
                    } else {
                        *overflow = true;
                    }
                }
                false
            });
            !lives.is_empty()
        });
        // A walk that frees little is not repeated before the next list.
        if self.ended > MAX_UNSEEN / 2 {
            self.cleaned_at = Some(last);
        }
    }

    /// The capture stops now, with `live` on the list; `runs` as in
    /// [`Self::listed`]. Who is new on the list started too late to be read.
    /// Only the first call counts.
    pub fn finish(&mut self, live: &[u32], runs: impl Fn(u32) -> Option<Option<Born>>) {
        if self.finished {
            return;
        }
        for pid in live {
            let Some(born) = runs(*pid) else {
                continue;
            };
            // Of a process that the last list named and nobody spoke of,
            // another row says what is missing.
            let known = self.lives.contains_key(pid) || self.listed_since.contains_key(pid);
            if self.has_list()
                && (self.is_another(*pid, born) || self.is_back(*pid, born) || !known)
            {
                self.arrived(*pid, None, born);
            }
        }
        let running: Vec<(u32, usize)> = (self.lives.iter())
            .filter_map(|(pid, lives)| Some((*pid, lives.len() - 1, lives.last()?)))
            .filter(|(_, _, life)| !life.is_over())
            .map(|(pid, index, _)| (pid, index))
            .collect();
        for (pid, index) in running {
            if !still_runs(&self.lives[&pid][index], runs(pid)) {
                self.change(pid, index, |life| life.gone_by(u64::MAX));
            }
        }
        self.finished = true;
        for (pid, lives) in &self.lives {
            for life in lives.iter().filter(|life| !life.is_over()) {
                let covered = (self.hold.as_ref()).is_some_and(|hold| hold.covers(*pid, life));
                if life.unread() && !covered {
                    self.seen.count(*pid, false, true, true);
                }
            }
        }
    }

    /// Whether the process that runs under `pid` had left, or was lost from
    /// sight.
    fn is_back(&self, pid: u32, born: Option<Born>) -> bool {
        let life = self.lives.get(&pid).and_then(|lives| lives.last());
        life.is_some_and(|life| (life.left || life.gone.is_some()) && still_runs(life, Some(born)))
    }

    /// Whether the process that runs under `pid` is none of those on record.
    fn is_another(&self, pid: u32, born: Option<Born>) -> bool {
        let since = born.and_then(|born| born.not_before);
        let since = since.unwrap_or(self.not_before(pid));
        self.lives.contains_key(&pid) && self.find(pid, u64::MAX, born, since).is_none()
    }
}

/// Remembers for a while when a process ended that is on record no more.
fn let_go(ends: &mut BTreeMap<u32, u64>, pid: u32, at: u64) {
    if ends.len() < MAX_RUNNING || ends.contains_key(&pid) {
        let end = ends.entry(pid).or_default();
        *end = (*end).max(at);
    }
}

/// Whether the process that a look at its number found is this one.
fn still_runs(life: &Life, found: Option<Option<Born>>) -> bool {
    found.is_some_and(|born| {
        born.zip(life.ticks)
            .is_none_or(|(born, ticks)| born.ticks == ticks)
    })
}

#[cfg(test)]
mod tests;
