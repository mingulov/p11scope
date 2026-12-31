//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/cli.rs

use super::*;

pub(super) fn usage_err(msg: impl Into<String>) -> CliError {
    CliError::Usage {
        message: crate::render::escape_controls(&msg.into()).into_owned(),
        topic: HelpTopic::Global,
    }
}

/// A textual option value (a number, a keyword, a hook spec). Linux hands
/// over bytes; a value that is not UTF-8 is a usage error, never a panic.
pub(super) fn require_value(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<String, CliError> {
    require_os_value(args, flag)?
        .into_string()
        .map_err(|value| usage_err(format!("{flag}: invalid value {value:?}: not valid UTF-8")))
}

/// A path option value, kept as the exact bytes given (M-9).
pub(super) fn require_os_value(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<OsString, CliError> {
    args.next()
        .ok_or_else(|| usage_err(format!("{flag} requires a value")))
}

/// A `--module` value. A relative path (not a bare name, which stays a name
/// to match) becomes absolute here, so the file is read before the first
/// call. Links are not resolved.
pub(super) fn require_module(
    args: &mut impl Iterator<Item = OsString>,
) -> Result<PathBuf, CliError> {
    let path = require_path(args, "--module")?;
    if !path.as_os_str().as_encoded_bytes().contains(&b'/') {
        return Ok(path);
    }
    Ok(std::path::absolute(&path).unwrap_or(path))
}

pub(super) fn require_path(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<PathBuf, CliError> {
    let value = require_os_value(args, flag)?;
    if value.is_empty() {
        return Err(usage_err(format!("{flag} requires a non-empty value")));
    }
    Ok(PathBuf::from(value))
}

/// One scope resolver for every scoped command: exactly one of the
/// scope flags must stand. `inspect` has no `--cgroup`, so it passes
/// `cgroup_allowed: false` (its `--cgroup` never parses: the flag is
/// unknown there). The missing-scope refusal uses one wording
/// everywhere; the conflict refusal names the flags the command
/// accepts.
pub(super) fn resolve_scope(
    pid: Option<u32>,
    cgroup: Option<PathBuf>,
    system: bool,
    cgroup_allowed: bool,
) -> Result<ScopeArg, CliError> {
    let selected = usize::from(pid.is_some()) + usize::from(cgroup.is_some()) + usize::from(system);
    if selected > 1 {
        if cgroup_allowed {
            return Err(usage_err(
                "--pid, --cgroup, and --system are mutually exclusive",
            ));
        }
        return Err(usage_err("--pid and --system are mutually exclusive"));
    }
    match (pid, cgroup, system) {
        (Some(pid), None, false) => Ok(ScopeArg::Pid(pid)),
        (None, Some(cgroup), false) => Ok(ScopeArg::Cgroup(cgroup)),
        (None, None, true) => Ok(ScopeArg::System),
        (None, None, false) => {
            if cgroup_allowed {
                Err(usage_err(
                    "exactly one of --pid, --cgroup, or --system is required",
                ))
            } else {
                Err(usage_err("exactly one of --pid or --system is required"))
            }
        }
        _ => unreachable!("mutual exclusion returns above"),
    }
}

/// One parser for every `-o` output path: `-` stays the caller's own
/// answer (stdout where the mode supports it, refused where it does
/// not), a value beginning with a dash is refused with a clear
/// message, and `./--quiet` still works because it begins with `.`.
pub(super) fn require_output_path(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<PathBuf, CliError> {
    let value = require_os_value(args, flag)?;
    if value.is_empty() {
        return Err(usage_err(format!("{flag} requires a non-empty value")));
    }
    if value == "-" {
        return Ok(PathBuf::from(value));
    }
    if value.as_bytes().starts_with(b"-") {
        return Err(usage_err(format!(
            "{flag} requires a path (prefix a leading dash with ./)"
        )));
    }
    Ok(PathBuf::from(value))
}

/// Flags and subcommands are matched as text; a non-UTF-8 word can never
/// equal one, so its lossy form is only ever shown in an "unknown" refusal.
pub(super) fn word(arg: &std::ffi::OsStr) -> std::borrow::Cow<'_, str> {
    arg.to_string_lossy()
}

/// Refuses the second use of an option that may stand once.
pub(super) fn once(seen: bool, flag: &str) -> Result<(), CliError> {
    if seen {
        return Err(usage_err(format!("{flag} given twice")));
    }
    Ok(())
}

/// A whole number above zero.
pub(super) fn require_positive<T: std::str::FromStr + Default + PartialEq>(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<T, CliError> {
    let v = require_value(args, flag)?;
    let value: T = v
        .parse()
        .map_err(|_| usage_err(format!("{flag}: invalid number {v:?}")))?;
    if value == T::default() {
        return Err(usage_err(format!("{flag} must be greater than zero")));
    }
    Ok(value)
}

/// A duration ([`parse_duration`]) above zero.
pub(super) fn require_duration(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<Duration, CliError> {
    let v = require_value(args, flag)?;
    let duration =
        parse_duration(&v).map_err(|e| usage_err(format!("{flag}: invalid value {v:?}: {e}")))?;
    if duration.is_zero() {
        return Err(usage_err(format!("{flag} must be greater than zero")));
    }
    Ok(duration)
}

pub(super) fn require_pid(args: &mut impl Iterator<Item = OsString>) -> Result<u32, CliError> {
    require_positive(args, "--pid")
}

pub(super) fn require_output_owner(
    args: &mut impl Iterator<Item = OsString>,
) -> Result<(u32, u32), CliError> {
    let v = require_value(args, "--output-owner")?;
    crate::output::parse_output_owner(&v).map_err(usage_err)
}

/// `--output-owner` hands over a report file, so it needs one.
pub(super) fn owner_needs_out(
    output_owner: Option<(u32, u32)>,
    out: Option<&std::path::Path>,
) -> Result<(), CliError> {
    if output_owner.is_some() && out.is_none() {
        return Err(usage_err(
            "--output-owner needs -o <file> (it trusts the report's directories and hands the report over)",
        ));
    }
    Ok(())
}

/// `--hook-symbol NAME[:abi]`, validated by the registry itself so the CLI has
/// no second copy of the ABI names; its message is propagated verbatim.
pub(super) fn add_hook(
    hooks: &mut HookRegistry,
    args: &mut impl Iterator<Item = OsString>,
) -> Result<(), CliError> {
    let spec = require_value(args, "--hook-symbol")?;
    hooks.add_spec(&spec).map_err(usage_err)
}

/// One place decides what an unrecognised argument means, so a misplaced
/// option gets its hint whichever subcommand it was typed after.
pub(super) fn unknown_arg(arg: &str) -> CliError {
    match arg {
        // Pause policy is only meaningful for a child this observer owns, so it
        // is refused by name everywhere else rather than silently ignored.
        "--pause" => usage_err(
            "--pause is a `p11scope run` option: only a child this observer started can be \
             paused",
        ),
        "--module-only" => usage_err(
            "--module-only is a profile/trace/run option; doctor takes no capture options",
        ),
        // Same for the run-as account: no other subcommand starts a child.
        "--user" => usage_err(
            "--user is a `p11scope run` option: only a child this observer started can run \
             as another account",
        ),
        other => usage_err(format!("unknown argument: {other}")),
    }
}

/// `run`'s unrecognised argument: a bare word is the command typed without
/// its `--` separator, so the refusal names the separator and the concrete
/// next command; a mistyped flag keeps the generic message.
pub(super) fn run_unknown_arg(arg: &str) -> CliError {
    if arg.starts_with('-') || arg.is_empty() {
        unknown_arg(arg)
    } else {
        usage_err(format!(
            "unknown argument: {arg} (run takes its command after `--`: `p11scope run -- {arg}`)"
        ))
    }
}
