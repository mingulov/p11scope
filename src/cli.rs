//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Command-line parsing for every subcommand: one parser body for profile and
//! trace, durations with suffixes, hints for removed flags.

use crate::attach::BackendSelection;
use crate::discovery::caller_registry::MAX_MAX_GAPS;
use crate::discovery::hooks::HookRegistry;
use p11scope_ebpf_common::CounterMode;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::time::Duration;

pub use self::args::*;
pub use self::parse_capture::*;
pub use self::parse_common::*;
use self::parse_inventory::*;
pub use self::scalars::*;
use self::values::*;
pub use self::verbosity::*;

#[cfg(test)]
pub(crate) use crate::cli_validation::manifest_attested_paths;
pub use crate::cli_validation::{
    FORWARDING_MODULE_NOTE, validate_excludes, validate_manifest_excludes,
    validate_module_only_capture, validate_module_only_excludes, validate_prearm_excludes,
};

mod help_text;

mod args;
mod parse_capture;
mod parse_common;
mod parse_inventory;
mod scalars;
mod values;
mod verbosity;
use help_text::{
    DOCTOR_HELP, INSPECT_HELP, PROFILE_HELP, RUN_HELP, inventory_cbom_help, inventory_diff_help,
    inventory_help, trace_help,
};
#[cfg(test)]
use help_text::{grouped_count, mib_or_bytes};

/// Crate-wide test serialization for the process-global text
/// verbosity: every test that sets verbosity holds this lock, so
/// interleaved save/set/restore sequences cannot leave the process
/// at the wrong level for unrelated tests running on other threads.
#[cfg(test)]
pub(crate) static TEXT_VERBOSITY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Holds [`TEXT_VERBOSITY_TEST_LOCK`] with a verbosity level until
/// dropped, restoring the previous level even on panic. The only
/// way tests set verbosity.
#[cfg(test)]
pub(crate) struct VerbosityTestGuard {
    previous: TextVerbosity,
    _serial: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl VerbosityTestGuard {
    pub(crate) fn set(verbosity: TextVerbosity) -> Self {
        let serial = TEXT_VERBOSITY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let previous = set_text_verbosity(verbosity);
        Self {
            previous,
            _serial: serial,
        }
    }
}

#[cfg(test)]
impl Drop for VerbosityTestGuard {
    fn drop(&mut self) {
        set_text_verbosity(self.previous);
    }
}

#[cfg(test)]
#[path = "cli_module_only_tests.rs"]
mod module_only_tests;

#[cfg(test)]
mod tests;
