//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which process or thread one `stat` record names, and how far it has come.

use scopekit_procfs::stat::{PF_EXITING, parse_stat};

/// Which process: its number and the time it started. Made only from a start
/// time that was read, so an unknown start never equals another unknown one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessId {
    number: u32,
    start_time: u64,
}

impl ProcessId {
    pub(crate) fn new(number: u32, start_time: u64) -> Self {
        Self { number, start_time }
    }

    pub fn number(&self) -> u32 {
        self.number
    }

    /// In clock ticks since boot, as `/proc` writes it.
    pub fn start_time(&self) -> u64 {
        self.start_time
    }
}

/// Why a `stat` record names no task. Readers put their own words to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatRefusal {
    /// The line is not framed as a stat record.
    Malformed,
    NoStartTime,
    NoFlags,
}

/// The fields of one `/proc/<pid>/stat` (or `task/<tid>/stat`) record. Made
/// only from a record that says when its task started and what its flags are:
/// the kernel always writes both, so without them nothing is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskStat {
    /// The first field; `None` only for a line that does not begin with it.
    pub(crate) number: Option<u32>,
    pub(crate) start_time: u64,
    pub(crate) state: u8,
    pub(crate) flags: u32,
    /// Field 20 (`num_threads`); `None` when the field is malformed.
    pub(crate) threads: Option<u32>,
}

impl TaskStat {
    /// Takes the whole record, so that a reader that counts the bytes it
    /// reads can do the reading itself.
    pub fn parse(stat: &[u8]) -> Result<Self, StatRefusal> {
        let fields = parse_stat(stat).map_err(|_| StatRefusal::Malformed)?;
        let number = stat
            .split(|byte| *byte == b' ')
            .next()
            .and_then(|word| std::str::from_utf8(word).ok())
            .and_then(|word| word.parse().ok());
        Ok(Self {
            number,
            start_time: fields.start_time.ok_or(StatRefusal::NoStartTime)?,
            state: fields.state_byte(),
            flags: fields.flags_u32().ok_or(StatRefusal::NoFlags)?,
            threads: fields
                .num_threads
                .and_then(|threads| u32::try_from(threads).ok()),
        })
    }

    /// Which process or thread the record is of.
    pub fn id(&self) -> Option<ProcessId> {
        self.number
            .map(|number| ProcessId::new(number, self.start_time))
    }

    pub fn start_time(&self) -> u64 {
        self.start_time
    }

    /// The state letter.
    pub fn state(&self) -> u8 {
        self.state
    }

    pub fn flags(&self) -> u32 {
        self.flags
    }

    pub fn threads(&self) -> Option<u32> {
        self.threads
    }

    /// A zombie or dead state. It is irreversible.
    pub fn dead(&self) -> bool {
        matches!(self.state, b'Z' | b'X' | b'x')
    }

    /// Inside `do_exit`, or past it: `PF_EXITING` is never cleared.
    pub fn exiting(&self) -> bool {
        self.flags & PF_EXITING != 0
    }

    /// A known live state, and not on the way out.
    pub fn live_nonexiting(&self) -> bool {
        matches!(
            self.state,
            b'R' | b'S' | b'D' | b'T' | b't' | b'I' | b'P' | b'W'
        ) && !self.exiting()
    }

    /// A record that a test states by hand.
    #[cfg(any(test, feature = "test-hook"))]
    pub fn for_test(state: u8, flags: u32, start_time: u64) -> Self {
        Self {
            number: None,
            start_time,
            state,
            flags,
            threads: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "42 (a) b) S 1 42 42 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 5 0 99999 0 0";

    #[test]
    fn a_record_names_its_task_and_its_state() {
        let stat = TaskStat::parse(STAT.as_bytes()).unwrap();
        assert_eq!(stat.id(), Some(ProcessId::new(42, 99999)));
        assert_eq!(
            (
                stat.state(),
                stat.flags(),
                stat.threads(),
                stat.start_time()
            ),
            (b'S', 4_194_304, Some(5), 99999)
        );
        assert!(stat.live_nonexiting() && !stat.dead() && !stat.exiting());
        let zombie = TaskStat::parse(STAT.replace(") S ", ") Z ").as_bytes()).unwrap();
        assert!(zombie.dead() && !zombie.live_nonexiting());
        let exiting = TaskStat::for_test(b'R', 4_194_304 | PF_EXITING, 1);
        assert!(exiting.exiting() && !exiting.dead() && !exiting.live_nonexiting());
    }

    #[test]
    fn a_record_without_a_start_or_flags_names_nothing() {
        for (line, refusal) in [
            (String::from("42 no frame"), StatRefusal::Malformed),
            (STAT.replace(" 99999 ", " x "), StatRefusal::NoStartTime),
            (STAT.replace(" 4194304 ", " x "), StatRefusal::NoFlags),
        ] {
            assert_eq!(TaskStat::parse(line.as_bytes()), Err(refusal), "{line}");
        }
        // Without its first field the record still tells the state, but not which task.
        let unnumbered = TaskStat::parse(STAT.replacen("42 ", "x ", 1).as_bytes()).unwrap();
        assert_eq!(unnumbered.id(), None);
    }
}
