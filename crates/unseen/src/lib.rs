//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The programs that ran without being read, for every command: `profile`,
//! `trace`, `run` and `inventory` fill the same book and print its text.
//!
//! The book takes three kinds of facts: a complete list of the processes that
//! run, a process that started and still waits to be read, and the kernel's
//! record that a main thread ended. Whether a process was read is the only
//! thing that a command answers itself. Each program is counted once,
//! whichever fact comes first.

use std::collections::{BTreeMap, BTreeSet};

/// How many waiting programs, unread ends and closed waits are remembered,
/// each. More ends than that between two lists are counted as not tracked.
pub const MAX_UNSEEN: usize = 4096;

/// Processes that wait to be read, with the time they were first seen: `None`
/// when the clock could not be read.
pub type Waiting = BTreeMap<u32, Option<u64>>;

/// The name of the row that carries [`Unseen::text`].
pub const UNSEEN_PROGRAMS_SUBJECT: &str = "programs not read, calls may be missing";

/// How many process numbers are kept of each kind, and how many the text says.
const PIDS_KEPT: usize = 1024;
const PIDS_SHOWN: usize = 10;

/// `pids a, b, ...`: names the first ten of `pids` and says how many more
/// `count` holds, so that a storm of processes cannot flood a report.
pub fn bounded_pid_list(count: u64, pids: impl Iterator<Item = u32>) -> String {
    let shown: Vec<String> = pids.take(PIDS_SHOWN).map(|pid| pid.to_string()).collect();
    let more = count.saturating_sub(shown.len() as u64);
    let mut text = format!("pids {}", shown.join(", "));
    if more > 0 {
        text.push_str(&format!(", and {more} more"));
    }
    text
}

/// Programs of one kind: all are counted, the first ones also by number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Counted {
    count: u64,
    pids: BTreeSet<u32>,
}

impl Counted {
    fn add(&mut self, pid: u32) {
        self.count = self.count.saturating_add(1);
        if self.pids.len() < PIDS_KEPT {
            self.pids.insert(pid);
        }
    }

    fn take_back(&mut self, pid: u32) {
        self.count = self.count.saturating_sub(1);
        self.pids.remove(&pid);
    }

    fn numbers(&self) -> String {
        bounded_pid_list(self.count, self.pids.iter().copied())
    }

    #[cfg(test)]
    fn count(&self) -> u64 {
        self.count
    }

    #[cfg(test)]
    fn pids(&self) -> Vec<u32> {
        self.pids.iter().copied().collect()
    }
}

/// What a report says about the programs that nobody read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unseen {
    /// They ended before they were read.
    ended_unread: Counted,
    /// They still ran at the end of the capture and were not read.
    alive_at_end: Counted,
    /// Ends that found no room in the book, so that one program can be in
    /// here twice, and ends whose time is not known.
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
                "{} ended before p11scope could read {} ({})",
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
                "{} still ran unread at the end ({})",
                programs(self.alive_at_end.count),
                self.alive_at_end.numbers()
            ));
        }
        if self.not_tracked > 0 {
            parts.push(format!(
                "{} could not be followed",
                programs(self.not_tracked)
            ));
        }
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    /// The same facts for the JSON reports of all commands.
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "ended_unread": self.ended_unread.count,
            "ended_unread_pids": self.ended_unread.pids,
            "alive_at_end": self.alive_at_end.count,
            "alive_at_end_pids": self.alive_at_end.pids,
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
}

/// Why a waiting program is in the count already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CountedBy {
    /// The kernel's record of its end.
    End,
    /// It was found to have ended; the kernel's record may still come.
    Gone,
    /// The capture ended while it waited.
    CaptureEnd,
}

/// What a recorded end meant to the book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndTaken {
    /// It belongs to a program that waited to be read.
    OfWaiting,
    /// The program does not wait.
    OfOther,
    /// The same record came before.
    Repeated,
    /// No room: counted as not tracked. `first` for the first one.
    NoRoom { first: bool },
}

/// The one book of the programs that ran without being read.
#[derive(Default)]
pub struct UnseenPrograms {
    /// Programs that wait to be read, with the time they were first seen.
    /// Each leaves when it is read or when a list does not name it.
    waiting: Waiting,
    /// The waiting ones that are in the count already.
    counted: BTreeMap<u32, CountedBy>,
    /// Counted programs that a list no longer named, as `(pid, earliest,
    /// latest end)`: a record of their end that comes later says nothing
    /// new, and a reused number is outside of the two times.
    pruned: BTreeSet<(u32, u64, u64)>,
    /// An entry above found no room, so a late end can count twice.
    pruned_overflow: bool,
    /// Every process of the last list, with the start of the last list
    /// that did not name it: its present program cannot be older. 0 when
    /// the first list named it.
    listed_since: BTreeMap<u32, u64>,
    /// Start and end of the last list.
    last_list: Option<(Option<u64>, Option<u64>)>,
    /// Recorded ends of programs that nobody had read.
    ends: BTreeSet<(u32, u64)>,
    /// Those of them that belong to a program known by another fact. An
    /// end belongs to one program only.
    matched_ends: BTreeSet<(u32, u64)>,
    /// Start of the list after which there was still no room for ends.
    full_at_list: Option<u64>,
    ends_overflow: bool,
    /// The capture ended and was counted.
    finished: bool,
    seen: Unseen,
}
impl UnseenPrograms {
    /// What the report says.
    pub fn report(&self) -> &Unseen {
        &self.seen
    }

    /// Start of the last list; `None` before the first one or when the clock
    /// could not be read.
    pub fn last_list_start(&self) -> Option<u64> {
        self.last_list.and_then(|(start, _)| start)
    }

    /// The programs that wait, with the time they were first seen.
    pub fn waiting(&self) -> &Waiting {
        &self.waiting
    }

    /// Whether this waiting program is known to have ended.
    pub fn has_ended(&self, pid: u32) -> bool {
        matches!(
            self.counted.get(&pid),
            Some(CountedBy::End | CountedBy::Gone)
        )
    }

    /// Whether every program that waited was read or has ended.
    pub fn none_waits(&self) -> bool {
        self.waiting.keys().all(|pid| self.has_ended(*pid))
    }

    /// Whether an end of `pid` is on record that nobody had read.
    pub fn has_end(&self, pid: u32) -> bool {
        let mut ends = self.ends.range((pid, 0)..=(pid, u64::MAX));
        ends.next().is_some()
    }

    /// The ends on record that nobody had read, as `(pid, time)`.
    pub fn ends(&self) -> &BTreeSet<(u32, u64)> {
        &self.ends
    }

    /// Whether [`Self::finish`] was called.
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Whether an end found no room.
    pub fn lost_an_end(&self) -> bool {
        self.ends_overflow
    }

    /// Whether a list was made since the last try to make room for ends, and
    /// there is none: [`Self::forget_old_ends`] can help.
    pub fn wants_room(&self) -> bool {
        self.ends.len() >= MAX_UNSEEN
            && self.last_list_start().is_some()
            && self.full_at_list != self.last_list_start()
    }

    /// The present program of `pid` cannot have ended before this.
    pub fn earliest_end(&self, pid: u32) -> u64 {
        self.listed_since.get(&pid).copied().unwrap_or(0)
    }

    /// A process that runs now waits to be read. Its program is not older
    /// than `since`. `false` when there is no room: its end still counts.
    pub fn wait_for(&mut self, pid: u32, now_ns: Option<u64>, since: u64) -> bool {
        if self.waiting.contains_key(&pid) {
            return true;
        }
        if self.waiting.len() >= MAX_UNSEEN {
            return false;
        }
        self.waiting.insert(pid, now_ns);
        // Its end can have been recorded before it was seen to start.
        let own_end = self
            .ends
            .range((pid, since)..=(pid, u64::MAX))
            .find(|end| !self.matched_ends.contains(end))
            .copied();
        if let Some(end) = own_end {
            self.matched_ends.insert(end);
            self.counted.insert(pid, CountedBy::End);
        }
        true
    }

    /// The process started another program at `now_ns`: what was seen of it
    /// before is not this one.
    pub fn started(&mut self, pid: u32, now_ns: Option<u64>, since: u64) -> bool {
        // The last recorded end is older: another process has the number now.
        let ends = &self.ends;
        let mut of_pid = ends.range((pid, 0)..=(pid, u64::MAX));
        if self.counted.get(&pid) == Some(&CountedBy::End)
            && of_pid.next_back().is_some_and(|(_, at)| *at < since)
        {
            self.settle(pid);
        }
        if !self.has_ended(pid)
            && let Some(seen) = self.waiting.get_mut(&pid)
        {
            *seen = now_ns;
            return true;
        }
        self.wait_for(pid, now_ns, since)
    }

    /// The process was read, or it was looked at and needs no more.
    pub fn settle(&mut self, pid: u32) {
        self.waiting.remove(&pid);
        self.counted.remove(&pid);
    }

    /// The process was read by a look that began at `since`, and its end was
    /// recorded before the result was in: it does not count.
    pub fn was_read(&mut self, pid: u32, since: u64) {
        self.settle(pid);
        let end = (self.ends.range((pid, since)..=(pid, u64::MAX)).next()).copied();
        if let Some(end) = end {
            self.ends.remove(&end);
            self.matched_ends.remove(&end);
            self.seen.ended_unread.take_back(pid);
        }
    }

    /// The kernel recorded at `at` the end of a program that nobody had read.
    pub fn ended(&mut self, pid: u32, at: u64) -> EndTaken {
        if self.ends.contains(&(pid, at)) {
            return EndTaken::Repeated;
        }
        if self.ends.len() >= MAX_UNSEEN {
            self.seen.not_tracked = self.seen.not_tracked.saturating_add(1);
            let first = !std::mem::replace(&mut self.ends_overflow, true);
            return EndTaken::NoRoom { first };
        }
        self.ends.insert((pid, at));
        if self.waiting.contains_key(&pid) && self.earliest_end(pid) <= at {
            self.matched_ends.insert((pid, at));
            match self.counted.insert(pid, CountedBy::End) {
                Some(CountedBy::Gone) => return EndTaken::OfWaiting,
                // A process ends once: this was another one.
                Some(CountedBy::End) => {
                    self.seen.ended_unread.add(pid);
                    return EndTaken::OfOther;
                }
                Some(CountedBy::CaptureEnd) => self.seen.alive_at_end.take_back(pid),
                None => {}
            }
            self.seen.ended_unread.add(pid);
            return EndTaken::OfWaiting;
        }
        let pruned = self
            .pruned
            .range((pid, 0, 0)..=(pid, at, u64::MAX))
            .find(|(_, _, latest)| at <= *latest)
            .copied();
        if let Some(entry) = pruned {
            self.pruned.remove(&entry);
            self.matched_ends.insert((pid, at));
            return EndTaken::OfOther;
        }
        self.seen.ended_unread.add(pid);
        EndTaken::OfOther
    }

    /// Keeps the end of a program that was read, so that a second delivery
    /// and a later program with this number find it taken. `false`: no room.
    pub fn keep_read_end(&mut self, pid: u32, at: u64) -> bool {
        let room = self.ends.len() < MAX_UNSEEN;
        if room {
            self.ends.insert((pid, at));
            self.matched_ends.insert((pid, at));
        } else {
            self.ends_overflow = true;
        }
        room
    }

    /// An end whose time could not be read: the count may be too low.
    pub fn note_end_without_time(&mut self) {
        self.seen.not_tracked = self.seen.not_tracked.saturating_add(1);
    }

    /// Counts the end of a program that waits, unless it is counted. `false`
    /// when it does not wait, so nothing counts it.
    pub fn found_gone(&mut self, pid: u32) -> bool {
        if !self.waiting.contains_key(&pid) {
            return false;
        }
        if let std::collections::btree_map::Entry::Vacant(uncounted) = self.counted.entry(pid) {
            uncounted.insert(CountedBy::Gone);
            self.seen.ended_unread.add(pid);
        }
        true
    }

    /// A list made between `start` and `end` names exactly `live`. A waiting
    /// program that it does not name has ended, unless it was first seen
    /// after the list. `true` when a counted one found no room and may count
    /// again; said once.
    pub fn listed(&mut self, live: &BTreeSet<u32>, start: Option<u64>, end: Option<u64>) -> bool {
        let previous = self.last_list_start();
        self.last_list = Some((start, end));
        let full = self.pruned_overflow;
        let latest = end.unwrap_or(u64::MAX);
        let after = |seen: Option<u64>| seen.zip(start).is_some_and(|(seen, start)| seen > start);
        let gone: Vec<u32> = (self.waiting.iter())
            .filter(|(pid, seen)| !live.contains(pid) && !after(**seen))
            .map(|(pid, _)| *pid)
            .collect();
        for pid in gone {
            self.waiting.remove(&pid);
            let earliest = self.earliest_end(pid);
            match self.counted.remove(&pid) {
                Some(CountedBy::End) => continue,
                Some(CountedBy::Gone) => {}
                Some(CountedBy::CaptureEnd) => {
                    self.seen.alive_at_end.take_back(pid);
                    self.seen.ended_unread.add(pid);
                }
                None => self.seen.ended_unread.add(pid),
            }
            if self.pruned.len() >= MAX_UNSEEN {
                self.pruned_overflow = true;
            } else {
                self.pruned.insert((pid, earliest, latest));
            }
        }
        self.listed_since.retain(|pid, _| live.contains(pid));
        for pid in live {
            (self.listed_since.entry(*pid)).or_insert(previous.unwrap_or(0));
        }
        self.pruned_overflow && !full
    }

    /// The same for a capture of one process, which counts nobody else.
    pub fn listed_one(&mut self, live: &BTreeSet<u32>, start: Option<u64>, end: Option<u64>) {
        self.last_list = Some((start, end));
        self.waiting.retain(|pid, _| live.contains(pid));
        self.counted.retain(|pid, _| live.contains(pid));
    }

    /// Forgets the ends that no later fact can ask about: `held` does not
    /// name the process, and the end lies before every program that can still
    /// be seen under this number.
    pub fn forget_old_ends(&mut self, held: &BTreeSet<u32>) {
        let Some(last) = self.last_list_start() else {
            return;
        };
        let listed = &self.listed_since;
        self.ends.retain(|(pid, at)| {
            held.contains(pid) || *at >= listed.get(pid).copied().unwrap_or(last)
        });
        let kept = &self.ends;
        self.matched_ends.retain(|end| kept.contains(end));
        self.full_at_list = (self.ends.len() >= MAX_UNSEEN).then_some(last);
    }

    /// Whether the last list named `pid`.
    pub fn was_listed(&self, pid: u32) -> bool {
        self.listed_since.contains_key(&pid)
    }

    /// The capture ended with `live` running. A program that `read` does not
    /// know started too late to be read. Counts every program that waits, as
    /// ended when `gone` says so. Only the first call counts.
    pub fn finish(
        &mut self,
        live: &[u32],
        read: impl Fn(&Self, u32) -> bool,
        gone: impl Fn(u32) -> bool,
    ) {
        if std::mem::replace(&mut self.finished, true) {
            return;
        }
        let last = self.last_list_start().unwrap_or(0);
        for pid in live {
            if !read(self, *pid) {
                self.wait_for(*pid, None, last);
            }
        }
        for pid in self.waiting.keys() {
            if self.counted.contains_key(pid) {
                continue;
            }
            if gone(*pid) {
                self.counted.insert(*pid, CountedBy::Gone);
                self.seen.ended_unread.add(*pid);
            } else {
                self.counted.insert(*pid, CountedBy::CaptureEnd);
                self.seen.alive_at_end.add(*pid);
            }
        }
    }
}

#[cfg(test)]
mod tests;
