//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whether `/proc` shows the program that the owned child was released into.
//!
//! The end of the close-on-exec pipe says that an exec is under way, not that
//! it is done: since Linux 7.4 it can come while `/proc/PID` still shows the
//! old program, or a new memory without arguments and environment. So the
//! places of code, stack, arguments and environment are compared with those
//! from before the release. The kernel fills in the stack last.
//!
//! It hides these places from an observer without the right to look into the
//! process, such as one without root that starts a setuid program. The
//! arguments are not hidden with them, so they decide then, and are read only
//! then. A `/proc` mounted with `hidepid` hides the whole process. Then the end
//! of the pipe has to do.
//!
//! The kernel writes its record of the exec after all that. A capture waits
//! for the record too, so what it stamps from then on is later than it. With
//! the record a whole program is the new one, also when it has the places of
//! the old one, as p11scope that starts itself without address randomisation.

use super::*;
use std::hash::{Hash, Hasher};
use std::io::Read;

/// How long to wait between two looks.
const LOOK_AGAIN: Duration = Duration::from_micros(100);

/// How long to wait for the record of an exec that `/proc` shows. A full ring
/// loses it, which the capture counts, and that is no reason to stop the
/// program.
const RECORD_TIME: Duration = Duration::from_secs(1);

/// More of the arguments is not compared.
const ARGUMENT_BYTES: u64 = 64 * 1024;

/// What `/proc/PID` shows of the program of a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::run) enum ProgramLook {
    /// Start and end of the code, start of the stack, of the arguments, and
    /// the end of the environment.
    Shown([u64; 5]),
    /// The memory is not filled in yet, or is gone already.
    Empty,
    /// This observer may not see the places. A hash of the arguments, when
    /// there are any: they are compared and never kept.
    Hidden(Option<u64>),
    /// This `/proc` does not show the process to this observer.
    Unseen,
    /// The process ended.
    Ended,
}

impl ProgramLook {
    fn of(pid: u32) -> io::Result<Self> {
        let stat = scopekit_procfs::stat::read_stat_path(format!("/proc/{pid}/stat"));
        Ok(match Self::read(stat)? {
            Self::Hidden(_) => Self::Hidden(arguments_of(pid)?),
            look => look,
        })
    }

    /// The child is not reaped, so a missing entry is a hidden one.
    fn read(stat: io::Result<String>) -> io::Result<Self> {
        use io::ErrorKind::{InvalidData, NotFound, PermissionDenied};
        match stat {
            Ok(stat) => Self::parse(&stat)
                .ok_or_else(|| io::Error::new(InvalidData, "cannot parse the child's stat")),
            Err(error) if matches!(error.kind(), NotFound | PermissionDenied) => Ok(Self::Unseen),
            Err(error) => Err(error),
        }
    }

    fn parse(stat: &str) -> Option<Self> {
        let fields: Vec<_> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
        if scopekit_procfs::stat::stat_state_is_dead(fields.first()?) {
            return Some(Self::Ended);
        }
        // The first field here is field 3 of proc_pid_stat(5).
        let mut places = [0; 5];
        for (place, number) in places.iter_mut().zip([26, 27, 28, 48, 51]) {
            *place = fields.get(number - 3)?.parse().ok()?;
        }
        Some(match places {
            [1, 1, ..] => Self::Hidden(None),
            places if places.contains(&0) => Self::Empty,
            places => Self::Shown(places),
        })
    }

    /// Whether there is no more to wait for: the memory of the program is
    /// filled in, gone for good, or not to be seen at all.
    fn is_whole(self) -> bool {
        !matches!(self, Self::Empty | Self::Hidden(None))
    }

    /// Whether this whole program is another one than `old`, which was a copy
    /// of this process and had the arguments that `own_arguments` reads. One
    /// that nobody can see is taken for it: the pipe ended.
    fn differs_from(
        self,
        old: Self,
        own_arguments: impl FnOnce() -> io::Result<Option<u64>>,
    ) -> io::Result<bool> {
        Ok(match self {
            Self::Hidden(arguments) => arguments != own_arguments()?,
            Self::Unseen => true,
            look => look != old,
        })
    }
}

fn arguments_of(pid: u32) -> io::Result<Option<u64>> {
    let mut arguments = Vec::new();
    std::fs::File::open(format!("/proc/{pid}/cmdline"))?
        .take(ARGUMENT_BYTES)
        .read_to_end(&mut arguments)?;
    let mut hash = std::hash::DefaultHasher::new();
    arguments.hash(&mut hash);
    Ok((!arguments.is_empty()).then(|| hash.finish()))
}

fn look_error(source: io::Error) -> ExecHandoffError {
    ExecHandoffError::Io {
        phase: "program look",
        source,
    }
}

fn await_record(
    mut cancelled: impl FnMut() -> Option<i32>,
    mut recorded: impl FnMut() -> Option<bool>,
) -> Result<(), ExecHandoffError> {
    let end = crate::clock::now() + RECORD_TIME;
    while recorded() == Some(false) {
        if let Some(signal) = cancelled() {
            return Err(ExecHandoffError::Cancelled(signal));
        }
        if crate::clock::now() >= end {
            emit_capture_diagnostic(
                "p11scope: the kernel's record of the start of the command did not arrive",
            );
            break;
        }
        crate::clock::sleep(LOOK_AGAIN);
    }
    Ok(())
}

impl OwnedChild {
    pub(super) fn look_at_program(&mut self) -> Result<ProgramLook, ExecHandoffError> {
        #[cfg(test)]
        if let Some(look) = self.scripted_looks.pop_front() {
            return Ok(look);
        }
        ProgramLook::of(self.pid).map_err(look_error)
    }

    /// Waits until `/proc` shows a whole program, the same one in two looks.
    /// Without the record of the exec it must be another program than `old`.
    /// That confirms the exec. Then waits for the record, when `recorded`
    /// expects one: the program runs, so neither the end of this wait nor a
    /// cancellation in it is a reason to kill it.
    pub(super) fn await_new_program(
        &mut self,
        old: ProgramLook,
        deadline: Instant,
        mut cancelled: impl FnMut() -> Option<i32>,
        mut recorded: impl FnMut() -> Option<bool>,
    ) -> Result<(), ExecHandoffError> {
        loop {
            let look = self.look_at_program()?;
            // An exec that an ended process made is recorded already.
            let record = match look {
                ProgramLook::Ended => Some(true),
                look if look.is_whole() => recorded(),
                _ => Some(false),
            };
            // The second look comes after the record.
            if look.is_whole()
                && (record == Some(true)
                    || look
                        .differs_from(old, || arguments_of(std::process::id()))
                        .map_err(look_error)?)
                && self.look_at_program()? == look
            {
                self.program = Some(look);
                self.exec_confirmed = true;
                return match record {
                    Some(false) => await_record(cancelled, recorded),
                    _ => Ok(()),
                };
            }
            if let Some(signal) = cancelled() {
                return Err(ExecHandoffError::Cancelled(signal));
            }
            if crate::clock::now() >= deadline {
                return Err(ExecHandoffError::Io {
                    phase: "new program",
                    source: io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the kernel did not show the started program in time",
                    ),
                });
            }
            crate::clock::sleep(LOOK_AGAIN);
        }
    }

    /// Whether the child still runs the program that its start was confirmed
    /// with, and not one that this one started in its place. Where the places
    /// are hidden, a program that rewrote its arguments counts as another one:
    /// the capture goes on with ordinary discovery and names that gap.
    pub(super) fn runs_the_confirmed_program(&self) -> io::Result<bool> {
        Ok(self.program == Some(ProgramLook::of(self.pid)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_whole_program_that_differs_is_new() {
        let stat = |places: [u64; 5]| {
            let mut fields = vec!["0".to_owned(); 52];
            fields[0] = "S".into();
            for (place, number) in places.iter().zip([26, 27, 28, 48, 51]) {
                fields[number - 3] = place.to_string();
            }
            ProgramLook::parse(&format!("7 (a) b) {}", fields.join(" "))).unwrap()
        };
        let look = stat([10, 20, 30, 40, 50]);
        assert_eq!(look, ProgramLook::Shown([10, 20, 30, 40, 50]));
        let differs = |shown: ProgramLook| shown.differs_from(look, || Ok(Some(1))).unwrap();
        assert!(look.is_whole() && !differs(look));
        assert!(differs(stat([10, 20, 31, 40, 50])));
        // Partly filled in.
        for missing in 0..5 {
            let mut places = [11, 21, 31, 41, 51];
            places[missing] = 0;
            assert!(!stat(places).is_whole(), "{missing}");
        }
        // A `/proc` with `hidepid` answers 1 with EPERM and 2 with ENOENT.
        for errno in [libc::EPERM, libc::ENOENT] {
            let look = ProgramLook::read(Err(io::Error::from_raw_os_error(errno))).unwrap();
            assert_eq!(look, ProgramLook::Unseen);
            assert!(look.is_whole() && differs(look));
        }
        assert!(ProgramLook::read(Err(io::Error::from_raw_os_error(libc::EIO))).is_err());
        // Hidden places never differ. The arguments do.
        assert_eq!(stat([1, 1, 0, 0, 0]), ProgramLook::Hidden(None));
        assert!(!ProgramLook::Hidden(None).is_whole());
        assert!(!differs(ProgramLook::Hidden(Some(1))));
        assert!(differs(ProgramLook::Hidden(Some(2))));
    }
}
