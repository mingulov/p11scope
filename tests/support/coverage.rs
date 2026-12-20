//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Keep the coverage profile destination across a scrubbed spawn.
//!
//! Included only by integration tests that spawn an instrumented binary
//! with [`std::process::Command::env_clear`]; see `src/fixture_guard.rs`
//! for the `cfg(test)` mirror the library tests use.

use std::process::Command;

/// Pass an explicit coverage profile path through to a scrubbed `Command`.
///
/// Under `cargo llvm-cov` an instrumented child without `LLVM_PROFILE_FILE`
/// writes `default_*.profraw` into its working directory; the root
/// package's tests run with the workspace root as cwd, which tripped the
/// `scopekit-elf` closure hygiene in the coverage `rest` partition.
/// Restoring the variable keeps the child's profile in the coverage target
/// dir (where the report merges it) while every other scrubbed variable
/// stays scrubbed. `None` (an ordinary non-coverage run) changes nothing.
/// The name-only `LLVM_PROFILE_FILE_NAME` is intentionally not passed:
/// the coverage runtime reads `LLVM_PROFILE_FILE` alone.
///
/// Mirror of `src/fixture_guard.rs` (integration tests cannot link that
/// `cfg(test)` module). Keep the two bodies in sync.
pub fn apply_coverage_profile<'cmd>(
    cmd: &'cmd mut Command,
    profile: Option<&std::ffi::OsStr>,
) -> &'cmd mut Command {
    if let Some(path) = profile {
        cmd.env("LLVM_PROFILE_FILE", path);
    }
    cmd
}

/// A `Command` extension replacing [`Command::env_clear`] at
/// instrumented-child sites (see [`apply_coverage_profile`]): it clears
/// exactly like `env_clear`, then restores `LLVM_PROFILE_FILE` from the
/// parent. Outside coverage runs (variable absent) it is exactly
/// `env_clear`.
///
/// Mirror of `src/fixture_guard.rs` (integration tests cannot link that
/// `cfg(test)` module). Keep the two bodies in sync.
pub trait RetainCoverageProfile {
    fn env_clear_keep_coverage(&mut self) -> &mut Self;
}

impl RetainCoverageProfile for Command {
    fn env_clear_keep_coverage(&mut self) -> &mut Self {
        self.env_clear();
        let profile = std::env::var_os("LLVM_PROFILE_FILE");
        apply_coverage_profile(self, profile.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::apply_coverage_profile;
    use std::process::Command;

    #[test]
    fn coverage_profile_passthrough_sets_only_the_variable() {
        let mut cmd = Command::new("true");
        cmd.env_clear();
        apply_coverage_profile(&mut cmd, Some(std::ffi::OsStr::new("/cov/x-%p-%m.profraw")));
        let envs: Vec<_> = cmd.get_envs().collect();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].0, std::ffi::OsStr::new("LLVM_PROFILE_FILE"));
        assert_eq!(
            envs[0].1,
            Some(std::ffi::OsStr::new("/cov/x-%p-%m.profraw"))
        );
        let mut bare = Command::new("true");
        bare.env_clear();
        apply_coverage_profile(&mut bare, None);
        assert_eq!(bare.get_envs().count(), 0);
    }
}
