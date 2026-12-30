//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Does a process still run? The one answer, and what is known of a number
//! that nobody holds a pin on.

use super::leader_exit::LeaderExitReadBudget;
use super::*;
use scopekit_procfs::metered;
use scopekit_procfs::stat::{STAT_LIMIT, start_time_from_stat};

/// Whether a pinned process still runs. It has no short form that hides
/// `Unknown`: who asks says what happens then. Hooks and rows are taken away
/// only on `Ended`; on `Unknown` they stay and the next pass asks again.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Life {
    Runs,
    Ended(EndProof),
    /// Nothing is proven, and why.
    Unknown(String),
}

#[cfg(any(test, feature = "test-hook"))]
impl Life {
    /// A scripted process source that always knows the answer.
    pub fn for_test(runs: bool) -> Self {
        match runs {
            true => Self::Runs,
            false => Self::Ended(EndProof::for_test(0, false)),
        }
    }
}

/// That one process has ended. Made only here, from a ready pidfd, from its
/// `stat` record or from its number being free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndProof {
    number: u32,
    start_time: Option<u64>,
    by_pidfd: bool,
    /// Whether another process was seen under the number; `None`: not looked.
    taken: Option<bool>,
}

impl EndProof {
    /// Whether another process holds the number by now, or could: read when
    /// asked, and only a number that is free or still that of the ended
    /// process says no.
    pub fn number_taken_again(&self) -> bool {
        if let Some(taken) = self.taken {
            return taken;
        }
        taken_again(self.start_time, read_task_stat(self.number))
    }

    /// Whether the pin held the original pidfd: then nothing else was ever
    /// behind the pin, and what was proven about the process while it lived
    /// stands for good. A start time is only exact to a clock tick.
    pub fn by_pidfd(&self) -> bool {
        self.by_pidfd
    }

    #[cfg(any(test, feature = "test-hook"))]
    pub fn for_test(number: u32, taken: bool) -> Self {
        Self {
            number,
            start_time: None,
            by_pidfd: true,
            taken: Some(taken),
        }
    }
}

/// Whether a number of a process that has ended can be another one's by now.
pub(crate) fn taken_again(start_time: Option<u64>, stat: io::Result<TaskStat>) -> bool {
    match stat {
        Ok(stat) => start_time != Some(stat.start_time),
        Err(error) => !stat_error_means_reaped(&error),
    }
}

fn cannot_check(number: u32, error: impl std::fmt::Display) -> String {
    format!("cannot check whether original pid {number} exited: {error}")
}

/// What one look at the pidfd says.
pub(crate) fn life_by_pidfd<E: std::fmt::Display>(
    number: u32,
    start_time: Option<u64>,
    ready: Result<bool, E>,
) -> Life {
    match ready {
        Ok(false) => Life::Runs,
        Ok(true) => Life::Ended(EndProof {
            number,
            start_time,
            by_pidfd: true,
            taken: None,
        }),
        Err(error) => Life::Unknown(cannot_check(number, error)),
    }
}

/// What one reading of `stat` says about the process that started then. Its
/// main thread can finish while others go on, so a finished one ends the
/// process only as its last thread; a count of none was read while the record
/// was being released, which also happens when another thread calls `exec`.
///
/// A reading that fails is no end, not even "no such file": `/proc` can hide
/// a process that runs. Only `free`, that no process has the number, is.
/// `None`: `free` was not admitted.
pub(crate) fn life_by_stat<E: std::fmt::Display>(
    number: u32,
    start_time: u64,
    stat: Result<TaskStat, E>,
    free: impl FnOnce() -> Option<bool>,
) -> Option<Life> {
    let ended = |taken| {
        Life::Ended(EndProof {
            number,
            start_time: Some(start_time),
            by_pidfd: false,
            taken: Some(taken),
        })
    };
    Some(match stat {
        Ok(stat) if stat.start_time != start_time => ended(true),
        Ok(stat) if stat.dead() && stat.threads == Some(1) => ended(false),
        Ok(_) => Life::Runs,
        Err(_) if free()? => ended(false),
        Err(error) => Life::Unknown(cannot_check(number, error)),
    })
}

fn task_stat_of(record: &[u8]) -> io::Result<TaskStat> {
    TaskStat::parse(record).map_err(|_| {
        start_time_from_stat(&String::from_utf8_lossy(record))
            .err()
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stat flags"))
    })
}

fn read_task_stat(number: u32) -> io::Result<TaskStat> {
    task_stat_of(read_proc_stat(number)?.as_bytes())
}

/// [`PidPin::life`] for a process that is known only by its number and start
/// time.
pub fn life_by_start(number: u32, start_time: u64) -> Life {
    life_by_stat(number, start_time, read_task_stat(number), || {
        Some(number_is_free(number))
    })
    .expect("nothing here is refused")
}

/// [`life_by_start`] within a budget: four units for the record, and one more
/// when it cannot be read. `None`: the budget refused.
pub fn life_by_start_metered(
    number: u32,
    start_time: u64,
    admit: &mut dyn FnMut() -> bool,
) -> Option<Life> {
    let path = format!("/proc/{number}/stat");
    let stat = metered::read_record(&path, STAT_LIMIT as usize, admit)?
        .map_err(|error| error.to_string())
        .and_then(|record| task_stat_of(&record).map_err(|error| error.to_string()));
    life_by_stat(number, start_time, stat, || {
        Some(matches!(metered::pid_absent(number, admit)?, Ok(true)))
    })
}

impl PidPin {
    /// Whether the pinned process runs: one look at its pidfd, or without one
    /// a single reading of its `stat`.
    pub fn life(&self) -> Life {
        #[cfg(any(test, feature = "test-hook"))]
        generation_probe_test::probe();
        match (&self.pidfd, self.start_time) {
            (Some(pidfd), start) => life_by_pidfd(self.pid, start, pidfd_ready(pidfd)),
            (None, Some(start)) => life_by_start(self.pid, start),
            (None, None) => Self::no_start_time(),
        }
    }

    /// [`Self::life`] within a budget: one unit for a pidfd, at most five
    /// without. `None`: the budget refused.
    pub fn life_metered(&self, admit: &mut dyn FnMut() -> bool) -> Option<Life> {
        #[cfg(any(test, feature = "test-hook"))]
        generation_probe_test::probe();
        match (&self.pidfd, self.start_time) {
            (Some(pidfd), start) => {
                let ready = metered::poll_ready_once(pidfd.as_fd(), admit)?;
                Some(life_by_pidfd(self.pid, start, ready))
            }
            (None, Some(start)) => life_by_start_metered(self.pid, start, admit),
            (None, None) => Some(Self::no_start_time()),
        }
    }

    /// Whether one thread is left and it is in `do_exit`, or has finished (see
    /// [`number_has_ended`]). The caller has just found the pidfd quiet, so
    /// the number is still this process's.
    ///
    /// This says that the program **runs no more**: no user code runs again.
    /// It does not say that nothing more arrives about it: the kernel is still
    /// taking the thread down, and hooks in that path can make records. Who
    /// needs the program to **send no more** asks [`Self::life_within`].
    pub fn sole_thread_is_leaving(&self, work: &mut LeaderExitReadBudget) -> bool {
        self.start_time.is_some() && work.spend(2) && number_has_ended(self.pid, self.start_time)
    }

    /// [`Self::life`] for a program that is just ending: `Ended` also when
    /// every one of its threads is past its last instruction, though the
    /// kernel has not finished with them. Without `work` left nothing is proven,
    /// and without a pidfd only a free number is a proof.
    pub fn life_within(&self, work: &mut LeaderExitReadBudget) -> Life {
        self.life_counting_threads(work, false)
    }

    /// [`Self::life_within`], but the pidfd is looked at before the budget can
    /// refuse anything: a ready one is the answer however little time is left.
    /// It costs no look more than that.
    pub fn life_within_asking_first(&self, work: &mut LeaderExitReadBudget) -> Life {
        self.life_counting_threads(work, true)
    }

    fn life_counting_threads(&self, work: &mut LeaderExitReadBudget, ask_first: bool) -> Life {
        let ended = || {
            Life::Ended(EndProof {
                number: self.pid,
                start_time: self.start_time,
                by_pidfd: self.has_pidfd(),
                taken: None,
            })
        };
        if !self.has_pidfd() {
            return match number_is_free(self.pid) {
                true => ended(),
                false => Life::Unknown(cannot_check(self.pid, "it is held without a pidfd")),
            };
        }
        let first = ask_first.then(|| self.life());
        if let Some(Life::Ended(proof)) = first {
            return Life::Ended(proof);
        }
        if !work.spend(1) {
            return Life::Unknown(cannot_check(
                self.pid,
                "no work was left to count its threads",
            ));
        }
        match first.unwrap_or_else(|| self.life()) {
            Life::Runs if self.every_thread_is_done(work) => ended(),
            // It can have ended while its threads were counted.
            Life::Runs => self.life(),
            Life::Unknown(_) if number_is_free(self.pid) => ended(),
            answer => answer,
        }
    }

    fn no_start_time() -> Life {
        Life::Unknown("fallback process pin has no start time".into())
    }

    /// The end of the process, if its own pidfd proves it. Without a pidfd
    /// nothing is read and nothing is proven.
    pub fn ended_by_pidfd(&self) -> Option<EndProof> {
        self.pidfd.as_ref()?;
        match self.life() {
            Life::Ended(proof) => Some(proof),
            Life::Runs | Life::Unknown(_) => None,
        }
    }

    /// Whether the pinned process is proven to run.
    pub fn still_the_same(&self) -> bool {
        matches!(self.life(), Life::Runs)
    }

    pub fn original_exited(&self) -> Result<bool, String> {
        match self.life() {
            Life::Runs => Ok(false),
            Life::Ended(_) => Ok(true),
            Life::Unknown(why) => Err(why),
        }
    }

    /// Whether the main thread has finished. Other threads can go on: this
    /// says nothing about the end of the process.
    pub fn main_thread_gone(&self) -> bool {
        read_task_stat(self.pid).is_ok_and(|stat| {
            stat.dead() && self.start_time.is_none_or(|start| start == stat.start_time)
        })
    }
}

/// What `/proc` shows under a number. Nothing is held, so the next process
/// can take the number at any moment.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// No process has the number.
    Free,
    Held(TaskStat),
    /// Unreadable, and not proven free.
    Unknown,
}

pub fn look(number: u32) -> Look {
    match read_task_stat(number) {
        Ok(stat) => Look::Held(stat),
        Err(_) if number_is_free(number) => Look::Free,
        Err(_) => Look::Unknown,
    }
}

impl Look {
    pub fn is_free(&self) -> bool {
        matches!(self, Self::Free)
    }

    /// The number is free, or its main thread has finished.
    pub fn gone(&self) -> bool {
        match self {
            Self::Free => true,
            Self::Held(stat) => stat.dead(),
            Self::Unknown => false,
        }
    }
}

/// Whether no process has this number, from one `kill` with signal 0: it reads
/// nothing, and a hidden `/proc` cannot mislead it. A finished process that
/// nobody has collected still has its number.
pub fn number_is_free(number: u32) -> bool {
    matches!(metered::pid_absent(number, &mut || true), Some(Ok(true)))
}

/// Whether the main thread under this number runs its program no more: the
/// likely cause when a scan of the process failed. That covers a process in
/// the middle of `do_exit`: its memory map is gone, so its scan fails, but it
/// has not finished yet and its pidfd is quiet.
pub fn runs_no_more(number: u32) -> bool {
    let first = match look(number) {
        Look::Held(stat) if !stat.dead() => stat,
        other => return other.gone(),
    };
    leaves(&first, || look(number))
}

/// Whether the process that had this number, started at `start_time` if that
/// is known, has ended or is in the middle of `do_exit`. A main thread that
/// finished before its other threads is no end, so what it is and how many
/// there are comes from one record: a second one can say that the last thread
/// is left of a process that has just started another.
pub fn number_has_ended(number: u32, start_time: Option<u64>) -> bool {
    match look(number) {
        Look::Free => true,
        Look::Held(stat) => has_ended(&stat, start_time, || look(number)),
        Look::Unknown => false,
    }
}

pub(crate) fn has_ended(
    stat: &TaskStat,
    start_time: Option<u64>,
    again: impl FnOnce() -> Look,
) -> bool {
    start_time.is_some_and(|start| start != stat.start_time)
        || if stat.dead() {
            stat.threads == Some(1)
        } else {
            leaves(stat, again)
        }
}

fn leaves(first: &TaskStat, again: impl FnOnce() -> Look) -> bool {
    sole_thread_leaving(first)
        && match again() {
            Look::Held(second) => leaves_for_good(first, &second),
            other => other.is_free(),
        }
}

fn sole_thread_leaving(stat: &TaskStat) -> bool {
    stat.exiting() && stat.threads.is_some_and(|threads| threads <= 1)
}

/// Two reads of one process, both showing its only thread past the start of
/// `do_exit` (`PF_EXITING` is never cleared). One read is not enough: the
/// kernel prints the flags after the thread count, so the thread could have
/// started another one in between. The second count was taken when the thread
/// was already exiting and could start none.
pub(crate) fn leaves_for_good(first: &TaskStat, second: &TaskStat) -> bool {
    sole_thread_leaving(first)
        && sole_thread_leaving(second)
        && first.start_time == second.start_time
}
