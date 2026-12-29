//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! When the hooks have to leave a library file. A hook is one byte in the code,
//! at a place that is right for the bytes it was set in. In other bytes it can be
//! in the middle of an instruction, and a program that loads them crashes or gets
//! wrong results.

use crate::Hooks;

/// What is known about the bytes of a file that was read before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAnswer {
    /// The bytes are the ones that were read.
    Proven,
    /// Only the ctime differs. The bytes are being read again.
    Reading,
    /// Other bytes, for good.
    Changed,
    /// Reading it again failed. Nobody knows its bytes, and it is not asked
    /// again.
    Unreadable,
}

/// Whether the hooks of a held file leave it. `bytes` is about the bytes that the
/// hooks are in, not about times or mode: a file that was only touched keeps
/// them, and so does one that nobody can read, because taking them out would lose
/// calls that are most likely right. Hooks that were given up for new ones leave
/// also when the bytes are right, or each call would be seen twice.
pub fn hooks_leave(bytes: FileAnswer, hooks: Hooks) -> bool {
    bytes == FileAnswer::Changed || hooks == Hooks::Ended
}
