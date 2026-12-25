//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What a calling program supplies: its names on disk and in messages.

/// The program that writes result files through this crate.
pub trait Names: 'static {
    /// Begins the temporary and recovery file names, the recovery folder's
    /// name and every warning.
    const PROGRAM: &'static str;
    /// The option that names the result file, such as `-o`.
    const OUTPUT_FLAG: &'static str;
    /// The option that names another owner for the result file.
    const OWNER_FLAG: &'static str;
    /// A file name suggested when the given one is a directory.
    const EXAMPLE_FILE: &'static str;
    /// The command whose line-by-line file is linked at its name late.
    const STREAM_COMMAND: &'static str;
    /// Prints one diagnostic line; it must not block.
    fn warn(line: &str);
}
