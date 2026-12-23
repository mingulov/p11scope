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
//! arguments are never hidden, so they decide then.
//!
//! The kernel writes its record of the exec after all that. A capture waits
//! for the record too, so what it stamps from then on is later than it.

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
    /// The process ended.
    Ended,
}

/// The program before the release.
#[derive(Debug, Clone, Copy)]
pub(in crate::run) struct OldProgram {
    look: ProgramLook,
    arguments: Option<u64>,
}

impl ProgramLook {
    fn of(pid: u32) -> io::Result<Self> {
        let stat = scopekit_procfs::stat::read_stat_path(format!("/proc/{pid}/stat"))?;
        let look = Self::parse(&stat).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "cannot parse the child's stat")
        })?;
        Ok(match look {
            Self::Hidden(_) => Self::Hidden(arguments_of(pid)?),
            look => look,
        })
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

    /// Whether this is a whole program and another one than `old`.
    fn is_new_since(self, old: OldProgram) -> bool {
        match self {
            Self::Ended => true,
            Self::Empty | Self::Hidden(None) => false,
            Self::Hidden(arguments) => arguments != old.arguments,
            Self::Shown(_) => self != old.look,
        }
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

impl OwnedChild {
    fn look_at_program(&mut self) -> Result<ProgramLook, ExecHandoffError> {
        #[cfg(test)]
        if let Some(look) = self.scripted_looks.pop_front() {
            return Ok(look);
        }
        ProgramLook::of(self.pid).map_err(look_error)
    }

    pub(super) fn look_at_old_program(&mut self) -> Result<OldProgram, ExecHandoffError> {
        Ok(OldProgram {
            look: self.look_at_program()?,
            arguments: arguments_of(self.pid).map_err(look_error)?,
        })
    }

    /// Waits until `/proc` shows another program than `old`, the same one in
    /// two looks, and until the record of the exec is there, when `recorded`
    /// expects one. Keeps what it saw.
    pub(super) fn await_new_program(
        &mut self,
        old: OldProgram,
        deadline: Instant,
        mut cancelled: impl FnMut() -> Option<i32>,
        mut recorded: impl FnMut() -> Option<bool>,
    ) -> Result<(), ExecHandoffError> {
        let mut shown_at = None;
        loop {
            let look = self.look_at_program()?;
            if look.is_new_since(old) && self.look_at_program()? == look {
                self.program = Some(look);
                let waited = shown_at.get_or_insert_with(Instant::now).elapsed();
                // An exec that an ended process made is recorded already.
                if recorded() != Some(false) || look == ProgramLook::Ended {
                    return Ok(());
                }
                if waited >= RECORD_TIME {
                    emit_capture_diagnostic(
                        "p11scope: the kernel's record of the start of the command did not arrive",
                    );
                    return Ok(());
                }
            }
            if let Some(signal) = cancelled() {
                return Err(ExecHandoffError::Cancelled(signal));
            }
            if Instant::now() >= deadline {
                return Err(ExecHandoffError::Io {
                    phase: "new program",
                    source: io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the kernel did not show the started program in time",
                    ),
                });
            }
            std::thread::sleep(LOOK_AGAIN);
        }
    }

    /// Whether the child still runs the program that its start was confirmed
    /// with, and not one that this one started in its place.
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
        let old = OldProgram {
            look,
            arguments: Some(1),
        };
        assert!(!look.is_new_since(old));
        assert!(stat([10, 20, 31, 40, 50]).is_new_since(old));
        // Partly filled in.
        for missing in 0..5 {
            let mut places = [11, 21, 31, 41, 51];
            places[missing] = 0;
            assert!(!stat(places).is_new_since(old), "{missing}");
        }
        // Hidden places never differ. The arguments do.
        assert_eq!(stat([1, 1, 0, 0, 0]), ProgramLook::Hidden(None));
        assert!(!ProgramLook::Hidden(None).is_new_since(old));
        assert!(!ProgramLook::Hidden(Some(1)).is_new_since(old));
        assert!(ProgramLook::Hidden(Some(2)).is_new_since(old));
    }
}
