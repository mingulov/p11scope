//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! What a command without hooks on the loader says about the time after its
//! last look at a program.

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
    format!("{programs} loaded a library after p11scope's last look; it is not listed")
}
