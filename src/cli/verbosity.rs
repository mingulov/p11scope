//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/cli.rs

use super::*;

/// Terminal text verbosity (CLI-1 owner ruling): default output is
/// concise, `-v`/`--verbose` shows full detail, and `--quiet` prints
/// only the summary head. Where present, `--json` (inspect, inventory)
/// and `-o` (profile, trace, run, inventory) are always complete and
/// never consult this switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextVerbosity {
    Quiet,
    #[default]
    Concise,
    Verbose,
}

impl TextVerbosity {
    /// Maps the two flags to a level. Both together are a usage error,
    /// never a silent precedence.
    pub fn resolve(verbose: bool, quiet: bool) -> Result<Self, CliError> {
        match (verbose, quiet) {
            (true, true) => Err(usage_err("--quiet and --verbose are mutually exclusive")),
            (true, false) => Ok(Self::Verbose),
            (false, true) => Ok(Self::Quiet),
            (false, false) => Ok(Self::Concise),
        }
    }
}

/// The hint every concise text report ends with.
pub const VERBOSE_HINT: &str = "run with -v for details";

/// Run-scoped text verbosity, mirroring the scan-progress toggle: set
/// once at command entry, restored on exit, so the deep run wrappers
/// need no new display parameter. The default is [`TextVerbosity::Concise`].
pub(super) static TEXT_VERBOSITY: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);

/// Sets the run-scoped verbosity; returns the previous setting.
pub fn set_text_verbosity(verbosity: TextVerbosity) -> TextVerbosity {
    let next = match verbosity {
        TextVerbosity::Quiet => 0,
        TextVerbosity::Concise => 1,
        TextVerbosity::Verbose => 2,
    };
    match TEXT_VERBOSITY.swap(next, std::sync::atomic::Ordering::SeqCst) {
        0 => TextVerbosity::Quiet,
        2 => TextVerbosity::Verbose,
        _ => TextVerbosity::Concise,
    }
}

/// The current run-scoped verbosity.
pub fn text_verbosity() -> TextVerbosity {
    match TEXT_VERBOSITY.load(std::sync::atomic::Ordering::SeqCst) {
        0 => TextVerbosity::Quiet,
        2 => TextVerbosity::Verbose,
        _ => TextVerbosity::Concise,
    }
}

/// True only under `-v`/`--verbose`: full detail plus informational
/// stderr notes.
pub fn text_is_verbose() -> bool {
    text_verbosity() == TextVerbosity::Verbose
}

/// True only under `--quiet`: summary head only, for scripts.
pub fn text_is_quiet() -> bool {
    text_verbosity() == TextVerbosity::Quiet
}
