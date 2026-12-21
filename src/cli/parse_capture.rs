//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/cli.rs

use super::*;

/// `p11scope inspect`: one target or the whole machine, discovery options
/// only — no capture policy, no duration, no output file (spec §4.6).
/// `--pid` and `--system` name the scope and are mutually exclusive;
/// `--max-scan-pids` bounds the system two-phase scan like a capture.
pub(super) fn parse_inspect(
    mut args: impl Iterator<Item = OsString>,
) -> Result<InspectArgs, CliError> {
    let mut pid: Option<u32> = None;
    let mut system = false;
    let mut modules = Vec::new();
    let mut exclude_modules = Vec::new();
    let mut hooks = HookRegistry::builtin();
    let mut json = false;
    let mut max_scan_pids: Option<usize> = None;
    let mut verbose = false;
    let mut quiet = false;
    while let Some(a) = args.next() {
        match word(&a).as_ref() {
            "--help" | "-h" => return Err(CliError::Help(HelpTopic::Inspect)),
            "-v" | "--verbose" => verbose = true,
            "--quiet" => quiet = true,
            "--pid" => {
                if pid.is_some() {
                    return Err(usage_err("--pid given twice"));
                }
                pid = Some(require_pid(&mut args)?);
            }
            "--system" => {
                if system {
                    return Err(usage_err("--system given twice"));
                }
                system = true;
            }
            "--module" => modules.push(require_path(&mut args, "--module")?),
            "--module-only" => {
                return Err(usage_err(
                    "--module-only is not supported on inspect (inspect is a scanner; it is a profile/trace/run option)",
                ));
            }
            "--exclude-module" => {
                exclude_modules.push(require_path(&mut args, "--exclude-module")?)
            }
            "--hook-symbol" => add_hook(&mut hooks, &mut args)?,
            "--json" => json = true,
            "--max-scan-pids" => {
                if max_scan_pids.is_some() {
                    return Err(usage_err("--max-scan-pids given twice"));
                }
                let v = require_value(&mut args, "--max-scan-pids")?;
                let value = v
                    .parse::<usize>()
                    .map_err(|_| usage_err(format!("--max-scan-pids: invalid number {v:?}")))?;
                if value == 0 {
                    return Err(usage_err("--max-scan-pids must be greater than zero"));
                }
                max_scan_pids = Some(value);
            }
            other => return Err(unknown_arg(other)),
        }
    }
    if system && pid.is_some() {
        return Err(usage_err("--pid and --system are mutually exclusive"));
    }
    TextVerbosity::resolve(verbose, quiet)?;
    let scope = match (pid, system) {
        (Some(pid), false) => InspectScope::Pid(pid),
        (None, true) => InspectScope::System,
        (None, false) => return Err(usage_err("inspect requires --pid <n> or --system")),
        (Some(_), true) => unreachable!("mutual exclusion returns above"),
    };
    Ok(InspectArgs {
        scope,
        modules,
        exclude_modules,
        hooks,
        json,
        max_scan_pids,
        verbose,
        quiet,
    })
}

/// `p11scope doctor`: every argument optional — a lane nobody named is reported
/// as not applicable rather than failed.
pub(super) fn parse_doctor(
    mut args: impl Iterator<Item = OsString>,
) -> Result<DoctorArgs, CliError> {
    let mut doctor = DoctorArgs {
        pid: None,
        cgroup: None,
        extra_strict: false,
        verbose: false,
        quiet: false,
    };
    while let Some(a) = args.next() {
        match word(&a).as_ref() {
            "--help" | "-h" => return Err(CliError::Help(HelpTopic::Doctor)),
            "--pid" => {
                if doctor.pid.is_some() {
                    return Err(usage_err("--pid given twice"));
                }
                doctor.pid = Some(require_pid(&mut args)?);
            }
            "--cgroup" => {
                if doctor.cgroup.is_some() {
                    return Err(usage_err("--cgroup given twice"));
                }
                doctor.cgroup = Some(require_path(&mut args, "--cgroup")?);
            }
            "--extra-strict" => doctor.extra_strict = true,
            "-v" | "--verbose" => doctor.verbose = true,
            "--quiet" => doctor.quiet = true,
            "--module" => {
                return Err(usage_err(
                    "doctor --module is not supported; use 'p11scope inspect --pid <n> --module \
                     <provider.so>' to list mapped providers",
                ));
            }
            "--system" => {
                return Err(usage_err(
                    "doctor --system is not supported; use --pid <n> or --cgroup <path> \
                     to check a target",
                ));
            }
            "--json" => {
                return Err(usage_err(
                    "unknown argument: --json (doctor is text-only; inspect and inventory take --json)",
                ));
            }
            other => return Err(unknown_arg(other)),
        }
    }
    TextVerbosity::resolve(doctor.verbose, doctor.quiet)?;
    Ok(doctor)
}

/// Parses the arguments shared by `profile` and `trace` into one
/// `CaptureArgs`. Pure: no I/O, no process exit — the caller decides how
/// to report `CliError`.
pub fn parse_capture(
    kind: Kind,
    args: impl IntoIterator<Item = impl Into<OsString>>,
) -> Result<CaptureArgs, CliError> {
    let mut args = args.into_iter().map(Into::into);
    let mut common = Common::default();
    let mut pid: Option<u32> = None;
    let mut cgroup: Option<PathBuf> = None;
    let mut system = false;

    while let Some(a) = args.next() {
        let arg = word(&a);
        if capture_option(&mut common, &arg, &mut args)? {
            continue;
        }
        match arg.as_ref() {
            "--help" | "-h" => return Err(CliError::Help(kind.help_topic())),
            "--pid" => {
                if pid.is_some() {
                    return Err(usage_err("--pid given twice"));
                }
                pid = Some(require_pid(&mut args)?);
            }
            "--cgroup" => {
                if cgroup.is_some() {
                    return Err(usage_err("--cgroup given twice"));
                }
                cgroup = Some(require_path(&mut args, "--cgroup")?);
            }
            "--system" => {
                if system {
                    return Err(usage_err("--system given twice"));
                }
                system = true;
            }
            "--json" => {
                let route = match kind {
                    Kind::Profile => "profile writes JSON with -o FILE",
                    Kind::Trace => "trace writes with -o FILE (or -o - for stdout)",
                };
                return Err(usage_err(format!("unknown argument: --json ({route})")));
            }
            other => return Err(unknown_arg(other)),
        }
    }

    let scope = match (pid, cgroup, system) {
        (Some(p), None, false) => ScopeArg::Pid(p),
        (None, Some(c), false) => ScopeArg::Cgroup(c),
        (None, None, true) => ScopeArg::System,
        (None, None, false) => {
            return Err(usage_err(
                "exactly one of --pid, --cgroup, or --system is required",
            ));
        }
        _ => {
            return Err(usage_err(
                "--pid, --cgroup, and --system are mutually exclusive",
            ));
        }
    };

    if kind == Kind::Profile && common.max_events.is_some() {
        return Err(usage_err(
            "--max-events is a trace option; profile publishes one aggregate document",
        ));
    }
    if let Some(message) = crate::cli_validation::validate_module_only_capture(
        &common.module_only,
        &common.modules,
        &common.prearm_modules,
        &common.manifests,
        common.max_scan_pids,
        common.track_short_lived,
    ) {
        return Err(usage_err(message));
    }
    if kind == Kind::Trace && common.count_internal_calls {
        return Err(usage_err(
            "--count-internal-calls is a profile/run option; trace lists application calls only",
        ));
    }
    // The level itself resolves at command entry; parsing only refuses
    // the contradictory pair.
    TextVerbosity::resolve(common.verbose, common.quiet)?;

    let metrics = common.metrics_for(kind, "trace")?;
    let (out, out_is_stdout) = resolve_dash_out(kind, "profile", common.out)?;
    if common.output_owner.is_some() && out.is_none() {
        return Err(usage_err(
            "--output-owner needs -o <file> (it trusts the report's directories and hands the report over)",
        ));
    }
    Ok(CaptureArgs {
        kind,
        modules: common.modules,
        exclude_modules: common.exclude_modules,
        manifests: common.manifests,
        prearm_modules: common.prearm_modules,
        module_only: common.module_only,
        forwarding_modules: common.forwarding_modules,
        hooks: common.hooks,
        scope,
        metrics,
        counter_mode: common.counter_mode,
        select_endpoint: common.select_endpoint,
        duration: common.duration,
        out,
        out_is_stdout,
        output_owner: common.output_owner,
        max_events: common.max_events,
        max_scan_pids: common.max_scan_pids,
        ring_bytes: common.ring_bytes,
        drain_interval: common.drain_interval,
        unsafe_requested: common.unsafe_requested,
        allow_confined_uretprobe: common.allow_confined_uretprobe,
        attach_backend: common.attach_backend,
        track_short_lived: common.track_short_lived,
        verbose: common.verbose,
        quiet: common.quiet,
        count_internal_calls: common.count_internal_calls,
    })
}

/// `p11scope run`: the shared capture options, this observer's own pause
/// policy, and the command it starts. The command is everything after `--`,
/// taken verbatim so an argument meant for the child is never consumed here.
pub(super) fn parse_run(mut args: impl Iterator<Item = OsString>) -> Result<RunArgs, CliError> {
    let mut common = Common::default();
    let mut pause = PausePolicy::Auto;
    let mut pause_seen = false;
    let mut kill_on_timeout = false;
    let mut trace = false;
    let mut user: Option<OsString> = None;
    let mut command: Vec<OsString> = Vec::new();

    while let Some(a) = args.next() {
        let arg = word(&a);
        if capture_option(&mut common, &arg, &mut args)? {
            continue;
        }
        match arg.as_ref() {
            "--help" | "-h" => return Err(CliError::Help(HelpTopic::Run)),
            "--trace" => trace = true,
            "--user" => {
                if user.is_some() {
                    return Err(usage_err("--user given twice"));
                }
                let value = require_os_value(&mut args, "--user")?;
                if value.is_empty() {
                    return Err(usage_err("--user requires a non-empty value"));
                }
                user = Some(value);
            }
            "--pause" => {
                if pause_seen {
                    return Err(usage_err("--pause given twice"));
                }
                let v = require_value(&mut args, "--pause")?;
                pause_seen = true;
                pause = match v.as_str() {
                    "never" => PausePolicy::Never,
                    "auto" => PausePolicy::Auto,
                    "always" => PausePolicy::Always,
                    other => {
                        return Err(usage_err(format!(
                            "--pause: invalid value {other:?} (expected never|auto|always)"
                        )));
                    }
                };
            }
            "--kill-on-timeout" => kill_on_timeout = true,
            "--pid" | "--cgroup" | "--system" => {
                return Err(usage_err(
                    "run has no --pid, --cgroup, or --system: it captures exactly the command it starts",
                ));
            }
            "--" => {
                command.extend(args.by_ref());
                break;
            }
            "--json" => {
                return Err(usage_err(
                    "unknown argument: --json (run writes JSON with -o FILE (with --trace it streams text and also takes -o -))",
                ));
            }
            other => return Err(run_unknown_arg(other)),
        }
    }

    // 7.10b: an owned run arms the PID target-exec consumer for
    // its child, so the flag is accepted here like everywhere else.
    // No `--`, nothing after it, and an empty program name are the same
    // refusal: there is no command for this observer to start and own.
    if command.first().is_none_or(|program| program.is_empty()) {
        return Err(usage_err(
            "run requires a command: `p11scope run [options] -- CMD [ARGS...]`",
        ));
    }
    if let Some(message) = crate::cli_validation::validate_module_only_capture(
        &common.module_only,
        &common.modules,
        &common.prearm_modules,
        &common.manifests,
        common.max_scan_pids,
        common.track_short_lived,
    ) {
        return Err(usage_err(message));
    }
    let kind = if trace { Kind::Trace } else { Kind::Profile };
    if kind == Kind::Profile && common.max_events.is_some() {
        return Err(usage_err(
            "--max-events is a trace option; profile publishes one aggregate document",
        ));
    }
    if kind == Kind::Trace && common.count_internal_calls {
        return Err(usage_err(
            "--count-internal-calls is a profile/run option; trace lists application calls only",
        ));
    }
    TextVerbosity::resolve(common.verbose, common.quiet)?;
    let metrics = common.metrics_for(kind, "run --trace")?;
    let (out, out_is_stdout) = resolve_dash_out(kind, "run without --trace", common.out)?;
    if common.output_owner.is_some() && out.is_none() {
        return Err(usage_err(
            "--output-owner needs -o <file> (it trusts the report's directories and hands the report over)",
        ));
    }
    Ok(RunArgs {
        kind,
        modules: common.modules,
        exclude_modules: common.exclude_modules,
        manifests: common.manifests,
        prearm_modules: common.prearm_modules,
        module_only: common.module_only,
        forwarding_modules: common.forwarding_modules,
        hooks: common.hooks,
        metrics,
        counter_mode: common.counter_mode,
        select_endpoint: common.select_endpoint,
        duration: common.duration,
        out,
        out_is_stdout,
        output_owner: common.output_owner,
        max_events: common.max_events,
        max_scan_pids: common.max_scan_pids,
        ring_bytes: common.ring_bytes,
        drain_interval: common.drain_interval,
        unsafe_requested: common.unsafe_requested,
        allow_confined_uretprobe: common.allow_confined_uretprobe,
        pause,
        attach_backend: common.attach_backend,
        kill_on_timeout,
        track_short_lived: common.track_short_lived,
        verbose: common.verbose,
        quiet: common.quiet,
        count_internal_calls: common.count_internal_calls,
        user,
        command,
    })
}

/// `-o -` is stdout where the mode already streams there (trace and
/// `run --trace` print their lines to stdout when `-o` is omitted), and
/// is refused for profile, whose report requires a file: stdout carries
/// display frames only there. Either way no file literally named `-`
/// is ever created. The returned flag records the dash: stdout takes
/// the file's role as the complete sink there.
pub(super) fn resolve_dash_out(
    kind: Kind,
    profile_subject: &str,
    out: Option<PathBuf>,
) -> Result<(Option<PathBuf>, bool), CliError> {
    match out {
        Some(path) if path.as_os_str() == std::ffi::OsStr::new("-") => match kind {
            Kind::Trace => Ok((None, true)),
            Kind::Profile => Err(usage_err(format!(
                "-o - writes to stdout, which {profile_subject} does not support for its report \
                 (omit -o for display frames on stdout; the report requires a file)"
            ))),
        },
        out => Ok((out, false)),
    }
}
