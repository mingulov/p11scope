//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! p11scope's result files: `scopekit-resultfile` under this program's names,
//! and the parsing of its `--output-owner` option.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[cfg(test)]
pub(crate) use scopekit_resultfile::fault_seam;
pub(crate) use scopekit_resultfile::{
    CommitFailure, FinishReportStream, RecoveryAttemptError, commit_failure_for_recovery_save,
    entry_at, normalize_output_path, output_owner, remove_at, rename_at, rename_at_no_replace,
    sudo_invoker,
};
pub use scopekit_resultfile::{CommitFailureKind, set_output_owner};
#[cfg(test)]
pub(crate) use scopekit_resultfile::{
    StagingSyncFault, hold_recovered_override, hold_recovery_fallback, hold_staging_fail_create,
    hold_staging_fail_next_write, hold_staging_fail_sync, hold_staging_fail_write,
    hold_write_budget,
};

/// The names p11scope writes to disk and says to its user.
#[derive(Debug)]
pub struct P11scope;

impl scopekit_resultfile::Names for P11scope {
    const PROGRAM: &'static str = "p11scope";
    const OUTPUT_FLAG: &'static str = "-o";
    const OWNER_FLAG: &'static str = "--output-owner";
    const EXAMPLE_FILE: &'static str = "observed-profile.json";
    const STREAM_COMMAND: &'static str = "trace";

    fn warn(line: &str) {
        let _ = crate::sink::try_stderr_line(&crate::render::escape_controls(line));
    }
}

pub type AtomicFile = scopekit_resultfile::AtomicFile<P11scope>;
pub type PrivateStream = scopekit_resultfile::PrivateStream<P11scope>;
pub(crate) type RecoveryStaging = scopekit_resultfile::RecoveryStaging<P11scope>;
pub(crate) type TraceFileWriter = scopekit_resultfile::TraceFileWriter<P11scope>;

/// [`scopekit_resultfile::create_private_stream`] under p11scope's names.
pub fn create_private_stream(path: &Path) -> Result<PrivateStream, String> {
    scopekit_resultfile::create_private_stream(path)
}

pub(crate) fn create_private_stream_in(
    directory: &std::fs::File,
    path: &Path,
) -> Result<PrivateStream, String> {
    scopekit_resultfile::create_private_stream_in(directory, path)
}

pub(crate) fn recovered_base_dir() -> PathBuf {
    scopekit_resultfile::recovered_base_dir::<P11scope>()
}

pub(crate) fn recovery_base_chain(base: &Path) -> Vec<(PathBuf, &'static str)> {
    scopekit_resultfile::recovery_base_chain::<P11scope>(base)
}

pub(crate) fn save_serialized_report<T: ?Sized + serde::Serialize>(
    dest: &Path,
    report: &T,
) -> Result<PathBuf, RecoveryAttemptError> {
    scopekit_resultfile::save_serialized_report::<P11scope, T>(dest, report)
}

pub(crate) fn create_staging_over_chain(
    chain: &[(PathBuf, &'static str)],
    dest: &Path,
    cancelled: &dyn Fn() -> bool,
    fill: &mut dyn FnMut(&mut RecoveryStaging) -> Result<(), String>,
) -> Result<Option<RecoveryStaging>, RecoveryAttemptError> {
    scopekit_resultfile::create_staging_over_chain(chain, dest, cancelled, fill)
}

pub(crate) fn migrate_staging_over_chain(
    chain: &[(PathBuf, &'static str)],
    dest: &Path,
    cancelled: &dyn Fn() -> bool,
    journal: &mut RecoveryStaging,
    watermark: u64,
    record: &[u8],
) -> Result<Option<RecoveryStaging>, RecoveryAttemptError> {
    scopekit_resultfile::migrate_staging_over_chain(
        chain, dest, cancelled, journal, watermark, record,
    )
}

pub(crate) fn with_trace_file_sink<T>(
    out: Option<(PathBuf, std::io::BufWriter<std::fs::File>)>,
    body: impl FnOnce(&mut Option<TraceFileWriter>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    scopekit_resultfile::with_trace_file_sink(out, body)
}

#[cfg(test)]
pub(crate) fn atomic_file_test_fixture(path: &Path) -> AtomicFile {
    scopekit_resultfile::atomic_file_test_fixture(path)
}

#[cfg(test)]
pub(crate) use scopekit_resultfile::atomic_file_test_fixture_read_only;

/// Parses `--output-owner UID[:GID]`: two numeric non-root ids below
/// `u32::MAX`, the GID defaulting to the UID. Unlike the sudo pair,
/// the ids need no passwd entry — a container bind mount's host owner
/// normally has none inside the image.
pub(crate) fn parse_output_owner(value: &str) -> Result<(u32, u32), String> {
    let shape =
        || format!("--output-owner expects UID[:GID] with numeric non-root ids (got {value:?})");
    let (uid, gid) = match value.split_once(':') {
        Some((uid, gid)) => (uid, Some(gid)),
        None => (value, None),
    };
    let uid = scopekit_resultfile::parse_sudo_id(OsStr::new(uid)).ok_or_else(shape)?;
    let gid = match gid {
        None => uid,
        Some(gid) => scopekit_resultfile::parse_sudo_id(OsStr::new(gid)).ok_or_else(shape)?,
    };
    Ok((uid, gid))
}

/// Refuses `--output-owner` away from root: only root can hand the
/// report to another user. `None` when the flag is absent or the
/// caller is root.
pub fn output_owner_root_refusal(owner: Option<(u32, u32)>) -> Option<String> {
    let (uid, gid) = owner?;
    if unsafe { libc::geteuid() } == 0 {
        return None;
    }
    Some(format!(
        "--output-owner {uid}:{gid} needs root: only root can hand the report to another user. Run as root or omit the flag."
    ))
}

#[cfg(test)]
mod tests;
