//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/cli.rs

use super::*;

/// The discovery and capture options every capturing subcommand shares.
/// `metrics` stays `None` until `--mode` is given so `--trace`/`trace` can
/// refuse a mode whichever order the two were typed in.
/// `HookRegistry`'s own `Default` is the builtin set, so a defaulted `Common`
/// starts with exactly the five documented hook symbols.
#[derive(Debug, Default)]
pub(super) struct Common {
    pub(super) modules: Vec<PathBuf>,
    pub(super) exclude_modules: Vec<PathBuf>,
    pub(super) manifests: Vec<PathBuf>,
    pub(super) prearm_modules: Vec<PathBuf>,
    pub(super) module_only: Vec<PathBuf>,
    pub(super) forwarding_modules: Vec<PathBuf>,
    pub(super) hooks: HookRegistry,
    pub(super) metrics: Option<bool>,
    pub(super) counter_mode: Option<CounterMode>,
    pub(super) select_endpoint: Option<String>,
    pub(super) duration: Option<Duration>,
    pub(super) out: Option<PathBuf>,
    pub(super) output_owner: Option<(u32, u32)>,
    pub(super) max_events: Option<u64>,
    pub(super) max_scan_pids: Option<usize>,
    pub(super) ring_bytes: Option<u32>,
    pub(super) drain_interval: Option<Duration>,
    pub(super) unsafe_requested: bool,
    pub(super) allow_confined_uretprobe: bool,
    pub(super) track_short_lived: bool,
    pub(super) verbose: bool,
    pub(super) quiet: bool,
    pub(super) attach_backend: BackendSelection,
    /// `--attach-backend` is scalar like the rest, but its type has no
    /// unset state, so repeats are tracked separately.
    pub(super) attach_backend_seen: bool,
    /// `--count-internal-calls`: also show suppressed same-provider
    /// calls as a separate per-function count. Profile/run only.
    pub(super) count_internal_calls: bool,
}

impl Common {
    /// One `--mode` rule for every capture surface: raw event streaming has no
    /// mode, whether it was selected as the `trace` subcommand or `run --trace`.
    pub(super) fn metrics_for(&self, kind: Kind, subject: &str) -> Result<bool, CliError> {
        if self.select_endpoint.is_some() && self.counter_mode.is_none() {
            return Err(usage_err(
                "--select-endpoint requires --counter-mode counts|timestamps|latency \
                 on --mode metrics",
            ));
        }
        if self.counter_mode.is_some() {
            if kind != Kind::Profile || self.metrics != Some(true) {
                return Err(usage_err(
                    "--counter-mode requires --mode metrics on profile or run",
                ));
            }
            if self.unsafe_requested {
                return Err(usage_err(
                    "--counter-mode cannot be combined with --unsafe-unvalidated-metadata",
                ));
            }
        }
        match (kind, self.metrics) {
            (Kind::Trace, Some(_)) => Err(usage_err(format!(
                "{subject} has no --mode; it always streams raw events"
            ))),
            _ => Ok(self.metrics.unwrap_or(false)),
        }
    }
}

/// Handles one shared capture option, or reports that `arg` is not one — so
/// each subcommand keeps exactly its own rules for everything else.
pub(super) fn capture_option(
    common: &mut Common,
    arg: &str,
    args: &mut impl Iterator<Item = OsString>,
) -> Result<bool, CliError> {
    match arg {
        "--module" => common.modules.push(require_path(args, "--module")?),
        "--exclude-module" => common
            .exclude_modules
            .push(require_path(args, "--exclude-module")?),
        "--manifest" => common.manifests.push(require_path(args, "--manifest")?),
        "--prearm-module" => common
            .prearm_modules
            .push(require_path(args, "--prearm-module")?),
        "--module-only" => common
            .module_only
            .push(require_path(args, "--module-only")?),
        "--forwarding-module" => common
            .forwarding_modules
            .push(require_path(args, "--forwarding-module")?),
        "--hook-symbol" => add_hook(&mut common.hooks, args)?,
        "--mode" => {
            if common.metrics.is_some() {
                return Err(usage_err("--mode given twice"));
            }
            let v = require_value(args, "--mode")?;
            common.metrics = Some(match v.as_str() {
                "profile" => false,
                "metrics" => true,
                "trace" => {
                    return Err(usage_err(
                        "trace is a subcommand (`p11scope trace ...`) or the `run --trace` flag, \
                         not --mode trace",
                    ));
                }
                other => {
                    return Err(usage_err(format!(
                        "--mode: invalid value {other:?} (expected profile|metrics)"
                    )));
                }
            });
        }
        "--counter-mode" => {
            if common.counter_mode.is_some() {
                return Err(usage_err("--counter-mode given twice"));
            }
            let value = require_value(args, "--counter-mode")?;
            common.counter_mode = Some(CounterMode::parse(&value).ok_or_else(|| {
                usage_err(format!(
                    "--counter-mode: invalid value {value:?} (expected counts|timestamps|latency)"
                ))
            })?);
        }
        "--select-endpoint" => {
            if common.select_endpoint.is_some() {
                return Err(usage_err("--select-endpoint given twice"));
            }
            let value = require_value(args, "--select-endpoint")?;
            if value.is_empty() {
                return Err(usage_err(
                    "--select-endpoint: invalid value \"\" (expected one endpoint function name)",
                ));
            }
            common.select_endpoint = Some(value);
        }
        "--duration" => {
            if common.duration.is_some() {
                return Err(usage_err("--duration given twice"));
            }
            let v = require_value(args, "--duration")?;
            let duration = parse_duration(&v)
                .map_err(|e| usage_err(format!("--duration: invalid value {v:?}: {e}")))?;
            if duration.is_zero() {
                return Err(usage_err("--duration must be greater than zero"));
            }
            common.duration = Some(duration);
        }
        "--max-events" => {
            if common.max_events.is_some() {
                return Err(usage_err("--max-events given twice"));
            }
            let v = require_value(args, "--max-events")?;
            let value = v
                .parse::<u64>()
                .map_err(|_| usage_err(format!("--max-events: invalid number {v:?}")))?;
            if value == 0 {
                return Err(usage_err("--max-events must be greater than zero"));
            }
            common.max_events = Some(value);
        }
        "--max-scan-pids" => {
            if common.max_scan_pids.is_some() {
                return Err(usage_err("--max-scan-pids given twice"));
            }
            let v = require_value(args, "--max-scan-pids")?;
            let value = v
                .parse::<usize>()
                .map_err(|_| usage_err(format!("--max-scan-pids: invalid number {v:?}")))?;
            if value == 0 {
                return Err(usage_err("--max-scan-pids must be greater than zero"));
            }
            common.max_scan_pids = Some(value);
        }
        "--ring-bytes" => {
            if common.ring_bytes.is_some() {
                return Err(usage_err("--ring-bytes given twice"));
            }
            let v = require_value(args, "--ring-bytes")?;
            common.ring_bytes = Some(
                parse_ring_bytes(&v)
                    .map_err(|e| usage_err(format!("--ring-bytes: invalid value {v:?}: {e}")))?,
            );
        }
        "--drain-interval-ms" => {
            if common.drain_interval.is_some() {
                return Err(usage_err("--drain-interval-ms given twice"));
            }
            let v = require_value(args, "--drain-interval-ms")?;
            let ms = v
                .parse::<u64>()
                .map_err(|_| usage_err(format!("--drain-interval-ms: invalid number {v:?}")))?;
            if !(5..=60000).contains(&ms) {
                return Err(usage_err("--drain-interval-ms must be between 5 and 60000"));
            }
            common.drain_interval = Some(Duration::from_millis(ms));
        }
        "--attach-backend" => {
            if common.attach_backend_seen {
                return Err(usage_err("--attach-backend given twice"));
            }
            let v = require_value(args, "--attach-backend")?;
            common.attach_backend =
                BackendSelection::from_cli(&v).map_err(|e| usage_err(format!("{e:#}")))?;
            common.attach_backend_seen = true;
        }
        "-o" => {
            if common.out.is_some() {
                return Err(usage_err("-o given twice"));
            }
            common.out = Some(require_path(args, "-o")?);
        }
        "--output-owner" => {
            if common.output_owner.is_some() {
                return Err(usage_err("--output-owner given twice"));
            }
            let v = require_value(args, "--output-owner")?;
            common.output_owner = Some(crate::output::parse_output_owner(&v).map_err(usage_err)?);
        }
        "--unsafe-unvalidated-metadata" => common.unsafe_requested = true,
        "--allow-uretprobe-on-confined-target" => common.allow_confined_uretprobe = true,
        "--track-short-lived" => common.track_short_lived = true,
        "--count-internal-calls" => common.count_internal_calls = true,
        "-v" | "--verbose" => common.verbose = true,
        "--quiet" => common.quiet = true,
        _ => return Ok(false),
    }
    Ok(true)
}

/// The whole command line: the subcommand plus its own arguments. Pure — no I/O,
/// no process exit; the caller decides how to report `CliError`. Takes the
/// arguments as the OS gives them (`std::env::args_os`), so a non-UTF-8
/// argument is a usage error or, for a path or a `run` command word, kept
/// byte for byte — never a panic (M-9). `String` items still work.
pub fn parse(argv: impl IntoIterator<Item = impl Into<OsString>>) -> Result<Command, CliError> {
    let mut argv = argv.into_iter().map(Into::into);
    let first = argv.next();
    match first.as_deref().map(word).as_deref() {
        Some("--version" | "-V") => match argv.next() {
            None => Ok(Command::Version),
            Some(_) => Err(usage_err("--version takes no arguments")),
        },
        Some("profile") => parse_capture(Kind::Profile, argv)
            .map(Command::Profile)
            .map_err(|error| error.with_topic(HelpTopic::Profile)),
        Some("trace") => parse_capture(Kind::Trace, argv)
            .map(Command::Trace)
            .map_err(|error| error.with_topic(HelpTopic::Trace)),
        Some("run") => parse_run(argv)
            .map(Command::Run)
            .map_err(|error| error.with_topic(HelpTopic::Run)),
        Some("inspect") => parse_inspect(argv)
            .map(Command::Inspect)
            .map_err(|error| error.with_topic(HelpTopic::Inspect)),
        Some("doctor") => parse_doctor(argv)
            .map(Command::Doctor)
            .map_err(|error| error.with_topic(HelpTopic::Doctor)),
        Some("inventory") => {
            let mut args = argv.peekable();
            if args.peek().is_some_and(|value| value == "diff") {
                args.next();
                parse_inventory_diff(args)
                    .map(Command::InventoryDiff)
                    .map_err(|error| error.with_topic(HelpTopic::InventoryDiff))
            } else if args.peek().is_some_and(|value| value == "cbom") {
                args.next();
                parse_inventory_cbom(args)
                    .map(Command::InventoryCbom)
                    .map_err(|error| error.with_topic(HelpTopic::InventoryCbom))
            } else {
                parse_inventory(args)
                    .map(Command::Inventory)
                    .map_err(|error| error.with_topic(HelpTopic::Inventory))
            }
        }
        Some("--help" | "-h") => Err(CliError::Help(HelpTopic::Global)),
        Some("discover") => Err(usage_err(
            "`p11scope discover` was removed: run `p11scope-discover --module <provider.so> \
             -o <manifest.json>` (offline helper; executes provider code)",
        )),
        Some("help") => Err(parse_help_topic(argv)),
        Some(other) => Err(usage_err(format!("unknown subcommand: {other}"))),
        None => Err(CliError::Help(HelpTopic::Global)),
    }
}

/// `p11scope help [topic]`: the task list, or one command's scoped help.
/// Pure like `parse`: an unknown topic is a usage error, never a panic.
pub(super) fn parse_help_topic(argv: impl Iterator<Item = OsString>) -> CliError {
    let words: Vec<String> = argv.map(|arg| word(&arg).into_owned()).collect();
    let topic = match words
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["--help"] | ["-h"] => HelpTopic::Global,
        ["profile"] => HelpTopic::Profile,
        ["trace"] => HelpTopic::Trace,
        ["run"] => HelpTopic::Run,
        ["inspect"] => HelpTopic::Inspect,
        ["doctor"] => HelpTopic::Doctor,
        ["inventory"] => HelpTopic::Inventory,
        ["inventory", "diff"] => HelpTopic::InventoryDiff,
        ["inventory", "cbom"] => HelpTopic::InventoryCbom,
        [unknown] => {
            return usage_err(format!("unknown help topic: {unknown}"));
        }
        [_, _, ..] => {
            return usage_err("help takes one topic (`help inventory diff` for diff)");
        }
    };
    CliError::Help(topic)
}
