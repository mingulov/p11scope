//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! What a command says about the programs that have no hook on the loader:
//! the time after its last look at them. `inventory` has none at all, the
//! others none in a program that they found without a library.

/// The name of the row that carries [`ENDED_REASON`].
pub const ENDED_PROGRAMS_SUBJECT: &str =
    "programs that ended, libraries loaded last may be missing";

/// Why a report is not whole although each of these programs was read.
pub const ENDED_REASON: &str =
    "a program ended; a library that it loaded after p11scope's last look is not listed";

/// The name of the row that carries [`LOADED_REASON`].
pub const LOADED_LAST_SUBJECT: &str = "libraries loaded after the last look";

/// Why a report is not whole although these programs were read and still run.
pub const LOADED_REASON: &str =
    "a program loaded a library after p11scope's last look; it is not listed";

/// The name of the row that carries [`UNCHECKED_REASON`].
pub const UNCHECKED_SUBJECT: &str = "libraries not checked after the last look";

/// Why a report is not whole although these programs were read and still run:
/// what they have loaded could not be read at the end.
pub const UNCHECKED_REASON: &str =
    "p11scope could not check what a running program loaded after its last look";

/// How many programs a row speaks of, then why the report is not whole.
fn counted(why: &str, programs: u64) -> String {
    let many = programs != 1;
    let s = if many { "s" } else { "" };
    match why {
        ENDED_REASON => format!(
            "{programs} program{s} ended; a library that it loaded after p11scope's last look \
             is not listed"
        ),
        LOADED_REASON => format!(
            "{programs} program{s} loaded a library after p11scope's last look; it is not listed"
        ),
        _ => format!(
            "p11scope could not check what {programs} running program{s} loaded after its last look"
        ),
    }
}

/// The one rule for a program without a hook on the loader: what it loaded
/// after the last look is not known, however that is found. The counts are of
/// the programs in each case; the rows to file, each as its name and why.
pub fn last_look_rows(ended: u64, loaded: u64, unchecked: u64) -> Vec<(&'static str, String)> {
    [
        (ended, ENDED_PROGRAMS_SUBJECT, ENDED_REASON),
        (loaded, LOADED_LAST_SUBJECT, LOADED_REASON),
        (unchecked, UNCHECKED_SUBJECT, UNCHECKED_REASON),
    ]
    .into_iter()
    .filter(|(programs, ..)| *programs > 0)
    .map(|(programs, subject, why)| (subject, counted(why, programs)))
    .collect()
}

/// Reads one of the rows of [`last_look_rows`], word for word: the reason
/// without its number, and the number.
pub fn read_last_look_row(subject: &str, reason: &str) -> Option<(&'static str, u64)> {
    let why = match subject {
        ENDED_PROGRAMS_SUBJECT => ENDED_REASON,
        LOADED_LAST_SUBJECT => LOADED_REASON,
        UNCHECKED_SUBJECT => UNCHECKED_REASON,
        _ => return None,
    };
    let programs = reason
        .split(' ')
        .find_map(|word| word.parse::<u64>().ok())?;
    (programs > 0 && counted(why, programs) == reason).then_some((why, programs))
}
