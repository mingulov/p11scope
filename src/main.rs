//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! p11scope — non-interposing PKCS#11 observer (eBPF uprobes). CLI entry
//! point only: argument dispatch and the process exit code. Every capture
//! loop lives in the `p11scope` library crate (`src/run.rs`) so that
//! `profile`, `trace`, and `run` share exactly one profile loop and one trace
//! loop, and so integration tests can exercise them directly.

use std::io::Write as _;

use anyhow::{Context as _, Result};
use p11scope::cli::{self, CliError, Command};
use p11scope::{
    capture, capture_startup_signal_dispositions, doctor, failure_already_reported,
    failure_exit_code, inspect, inventory, inventory_cbom, inventory_diff, pidns, run_owned,
};

fn main() {
    // Glibc arena cap before anything can spawn a thread (quiet-host
    // legs: unbounded arenas grew RSS +2.6 MiB/h with every counted
    // structure flat; an explicit MALLOC_ARENA_MAX wins). Fail-open:
    // every outcome continues into the command.
    let _ = p11scope::allocator::apply_allocator_tuning();
    // `p11scope run`'s own member-stop watchdog, never a user command.
    if let Some(code) = p11scope::member_stop_watchdog_entry() {
        std::process::exit(code);
    }
    match run() {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(e) => {
            // Every failure the observer can name arrives here as one line: an
            // unreadable target, a stale manifest, an environment without BPF.
            // Never `eprintln!`: a closed stderr would turn exit 1 into a
            // panic (HIGH-4), so a failed diagnostic write is dropped. A link
            // cleanup abandoned by a second SIGINT already printed its
            // progress and "cleanup incomplete", and exits 130 like any
            // shell-interrupted command (SG-I7).
            if !failure_already_reported(&e) {
                let _ = p11scope::try_stderr_line(&format!("p11scope: {e:#}"));
            }
            std::process::exit(failure_exit_code(&e));
        }
    }
}

/// Writes exit-0 text (help, version) to stdout. A reader that went away
/// (`p11scope --help | head -1`, EPIPE) is not a failure of the command: the
/// Rust runtime ignores SIGPIPE, so `println!` would panic here (HIGH-4).
fn print_stdout(text: std::fmt::Arguments<'_>) -> Result<i32> {
    let mut stdout = std::io::stdout().lock();
    match stdout.write_fmt(text).and_then(|()| stdout.flush()) {
        Ok(()) => Ok(0),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(0),
        Err(error) => Err(error).context("writing stdout"),
    }
}

/// RAII guard arming the run-scoped text verbosity for one command, so
/// the deep run wrappers need no new display parameter. Restored on
/// drop; `--json` and `-o` never consult it.
struct VerbosityGuard {
    previous: cli::TextVerbosity,
}

impl VerbosityGuard {
    fn arm(verbose: bool, quiet: bool) -> Self {
        let level = cli::TextVerbosity::resolve(verbose, quiet)
            .expect("parse refuses --quiet beside --verbose");
        Self {
            previous: cli::set_text_verbosity(level),
        }
    }
}

impl Drop for VerbosityGuard {
    fn drop(&mut self) {
        cli::set_text_verbosity(self.previous);
    }
}

/// RAII guard arming the run-scoped `--output-owner` handover target
/// for one command, so the deep sink code needs no new parameter.
/// Restored on drop; commands without `-o` never arm it.
struct OutputOwnerGuard {
    previous: Option<(u32, u32)>,
}

impl OutputOwnerGuard {
    fn arm(owner: Option<(u32, u32)>) -> Self {
        Self {
            previous: p11scope::output::set_output_owner(owner),
        }
    }
}

impl Drop for OutputOwnerGuard {
    fn drop(&mut self) {
        p11scope::output::set_output_owner(self.previous);
    }
}

/// `--output-owner` hands the report to another user, which only root
/// can do: refuse it for anyone else like a usage error (exit 2),
/// before anything runs. Returns the exit code when refused.
fn refuse_output_owner_without_root(
    owner: Option<(u32, u32)>,
    topic: cli::HelpTopic,
) -> Option<i32> {
    let message = p11scope::output::output_owner_root_refusal(owner)?;
    let _ = p11scope::try_stderr_line(&format!("{message}\n{}", topic.hint()));
    Some(2)
}

fn run() -> Result<i32> {
    // Before any handler installs: the owned command inherits exactly the
    // dispositions captured here for every signal the observer changes.
    capture_startup_signal_dispositions();
    // `args_os`: `std::env::args()` panics on a non-UTF-8 argument (M-9).
    let parsed = cli::parse(std::env::args_os().skip(1));
    // Least privilege: shed every capability this command never needs
    // before it runs. Fail closed: a refused drop means the kernel or the
    // sandbox is not what the keep sets assume. Doctor reports the
    // invoking set, so its snapshot is recorded before the drop; the
    // drop itself still applies (least privilege, no exemption).
    if let Ok(command) = &parsed {
        if matches!(command, Command::Doctor(_))
            && let Some(effective) = p11scope::caps::read_effective()
        {
            p11scope::caps::set_invoking_effective(effective);
        }
        // Before the shed: preserve private stdout/stderr descriptions
        // while the full grant still holds, so later writes to an
        // invoker-owned pipe or terminal need no reopen (EACCES after
        // the shed) and no extra capability for the run.
        p11scope::preserve_stdio_private_descriptions();
        p11scope::caps::drop_unneeded_for_command(command)
            .context("cannot drop unneeded capabilities")?;
    }
    match parsed {
        Ok(Command::Version) => print_stdout(format_args!(
            "p11scope {} ({})\nCopyright (C) 2026 Denis Mingulov\nLicense GPL-3.0-or-later <https://gnu.org/licenses/gpl.html>. This is free software: you are free to change and redistribute it. There is NO WARRANTY, to the extent permitted by law.\n",
            env!("CARGO_PKG_VERSION"),
            p11scope::build_flavor()
        )),
        // `kind` travels inside the arguments, so both capture subcommands share
        // one arm as well as one parser.
        Ok(Command::Profile(a) | Command::Trace(a)) => {
            let _verbosity = VerbosityGuard::arm(a.verbose, a.quiet);
            let topic = match a.kind {
                cli::Kind::Profile => cli::HelpTopic::Profile,
                cli::Kind::Trace => cli::HelpTopic::Trace,
            };
            if let Some(code) = refuse_output_owner_without_root(a.output_owner, topic) {
                return Ok(code);
            }
            let _output_owner = OutputOwnerGuard::arm(a.output_owner);
            if let Err(message) = cli::validate_excludes(&a.modules, &a.exclude_modules)
                .and_then(|()| cli::validate_prearm_excludes(&a.prearm_modules, &a.exclude_modules))
                .and_then(|()| cli::validate_manifest_excludes(&a.manifests, &a.exclude_modules))
                .and_then(|()| cli::validate_forwarding(&a.forwarding_modules, &a.exclude_modules))
                .and_then(|()| {
                    cli::validate_module_only_excludes(&a.module_only, &a.exclude_modules)
                })
            {
                let _ = p11scope::try_stderr_line(&format!("{message}\n{}", topic.hint()));
                return Ok(2);
            }
            capture(&a).map(|()| 0)
        }
        // `run` owns its child from fork to reap and reports the status a shell
        // would. A child deliberately handed back still running, or reaped
        // by a requested `--kill-on-timeout` kill, is a success for the
        // observer, so it exits 0.
        Ok(Command::Run(a)) => {
            let _verbosity = VerbosityGuard::arm(a.verbose, a.quiet);
            if let Some(code) =
                refuse_output_owner_without_root(a.output_owner, cli::HelpTopic::Run)
            {
                return Ok(code);
            }
            let _output_owner = OutputOwnerGuard::arm(a.output_owner);
            if let Err(message) = cli::validate_excludes(&a.modules, &a.exclude_modules)
                .and_then(|()| cli::validate_prearm_excludes(&a.prearm_modules, &a.exclude_modules))
                .and_then(|()| cli::validate_manifest_excludes(&a.manifests, &a.exclude_modules))
                .and_then(|()| cli::validate_forwarding(&a.forwarding_modules, &a.exclude_modules))
                .and_then(|()| {
                    cli::validate_module_only_excludes(&a.module_only, &a.exclude_modules)
                })
            {
                let _ = p11scope::try_stderr_line(&format!(
                    "{message}\n{}",
                    cli::HelpTopic::Run.hint()
                ));
                return Ok(2);
            }
            // The `--user` selection refuses like a usage error (exit 2)
            // before anything is resolved, forked, or attached.
            if let Some(user) = a.user.as_deref()
                && let Err(message) = p11scope::check_run_user(user)
            {
                let _ = p11scope::try_stderr_line(&format!(
                    "{message}\n{}",
                    cli::HelpTopic::Run.hint()
                ));
                return Ok(2);
            }
            run_owned(&a).map(|outcome| outcome.exit_code())
        }
        // Both of `inspect`'s hard failures — a pid that names nothing, and a target
        // that exited while its objects were being pinned — mean "the target could
        // not be read at all": one line here, exit 1, never a panic. A
        // fully-unreadable machine fails the same way under `--system`.
        Ok(Command::Inspect(a)) => {
            let _verbosity = VerbosityGuard::arm(a.verbose, a.quiet);
            if let Err(message) = cli::validate_excludes(&a.modules, &a.exclude_modules) {
                let _ = p11scope::try_stderr_line(&format!(
                    "{message}\n{}",
                    cli::HelpTopic::Inspect.hint()
                ));
                return Ok(2);
            }
            let scope = match a.scope {
                cli::InspectScope::Pid(pid) => format!("inspect --pid {pid}"),
                cli::InspectScope::System => "inspect --system".to_string(),
            };
            inspect::run(
                a.scope,
                &a.modules,
                &a.exclude_modules,
                &a.hooks,
                a.json,
                a.max_scan_pids,
            )
            .map_err(|error| {
                if error.is::<p11scope::process::MissingNamedProcess>() {
                    error
                } else {
                    error.context(scope)
                }
            })
        }
        Ok(Command::Doctor(a)) => {
            let _verbosity = VerbosityGuard::arm(a.verbose, a.quiet);
            doctor::run(a.pid, a.cgroup.as_deref(), a.extra_strict)
        }
        Ok(Command::InventoryDiff(a)) => {
            let _verbosity = VerbosityGuard::arm(a.verbose, a.quiet);
            if let Some(code) =
                refuse_output_owner_without_root(a.output_owner, cli::HelpTopic::InventoryDiff)
            {
                return Ok(code);
            }
            let _output_owner = OutputOwnerGuard::arm(a.output_owner);
            inventory_diff::run(&a)
        }
        Ok(Command::InventoryCbom(a)) => {
            let _verbosity = VerbosityGuard::arm(a.verbose, a.quiet);
            if let Some(code) =
                refuse_output_owner_without_root(a.output_owner, cli::HelpTopic::InventoryCbom)
            {
                return Ok(code);
            }
            let _output_owner = OutputOwnerGuard::arm(a.output_owner);
            inventory_cbom::run(&a)
        }
        // `inventory`'s hard failures — an unreadable target, an
        // unwritable `-o` — mean "nothing could be observed": one line
        // here, exit 1, never a panic and never an empty-success report.
        Ok(Command::Inventory(a)) => {
            let _verbosity = VerbosityGuard::arm(a.verbose, a.quiet);
            if let Some(code) =
                refuse_output_owner_without_root(a.output_owner, cli::HelpTopic::Inventory)
            {
                return Ok(code);
            }
            let _output_owner = OutputOwnerGuard::arm(a.output_owner);
            if let Err(message) = cli::validate_excludes(&a.modules, &a.exclude_modules)
                .and_then(|()| cli::validate_prearm_excludes(&a.prearm_modules, &a.exclude_modules))
                .and_then(|()| cli::validate_manifest_excludes(&a.manifests, &a.exclude_modules))
                .and_then(|()| cli::validate_forwarding(&a.forwarding_modules, &a.exclude_modules))
            {
                let _ = p11scope::try_stderr_line(&format!(
                    "{message}\n{}",
                    cli::HelpTopic::Inventory.hint()
                ));
                return Ok(2);
            }
            let scope = match &a.scope {
                cli::ScopeArg::Pid(pid) => format!("inventory --pid {pid}"),
                cli::ScopeArg::System => "inventory --system".to_string(),
                cli::ScopeArg::Cgroup(_) => "inventory --cgroup".to_string(),
            };
            // DR-K8S-1: `inventory::run` refuses a mismatched --pid by
            // name before anything runs; that line is already complete.
            inventory::run(
                a.scope,
                &a.modules,
                &a.exclude_modules,
                &a.manifests,
                &a.prearm_modules,
                &a.forwarding_modules,
                &a.hooks,
                a.json,
                a.max_scan_pids,
                a.max_gaps,
                a.max_endpoints,
                a.duration,
                a.out.as_deref(),
                a.dashboard,
                a.event_log.as_deref(),
                a.event_rotate_bytes,
                a.event_max_files,
                a.event_interval,
                a.capture,
                a.attach_backend,
                a.diagnostics.as_deref(),
                a.diagnostics_pid,
                a.identity_backend,
                a.identity_backend_explicit,
                a.caller_metadata,
                a.key_operations,
                a.key_sizes,
                a.provider_info,
                a.quiet,
            )
            .map_err(|error| {
                if error.is::<pidns::NumberingMismatch>()
                    || error.is::<p11scope::process::MissingNamedProcess>()
                {
                    error
                } else {
                    error.context(scope)
                }
            })
        }
        // Exit-0 help goes to stdout, so `p11scope --help | grep …` works.
        Err(CliError::Help(topic)) => print_stdout(format_args!("{}\n", topic.text())),
        Err(CliError::Usage { message, topic }) => {
            let _ = p11scope::try_stderr_line(&format!("{message}\n{}", topic.hint()));
            Ok(2)
        }
    }
}
