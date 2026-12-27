//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/cli.rs

use super::*;

/// What differs between the two commands that read saved files.
struct Offline {
    name: &'static str,
    topic: HelpTopic,
    inputs: usize,
    wrong_count: &'static str,
    empty_input: &'static str,
    stdin: &'static str,
    internal_calls: &'static str,
}

struct OfflineArgs {
    inputs: Vec<PathBuf>,
    json: bool,
    out: Option<PathBuf>,
    output_owner: Option<(u32, u32)>,
    verbose: bool,
    quiet: bool,
}

/// The arguments of a saved-file command: its input paths and the report
/// options both share. Every refusal points at the command's own help.
fn parse_offline(
    mut args: impl Iterator<Item = OsString>,
    command: &Offline,
) -> Result<OfflineArgs, CliError> {
    let topic = command.topic;
    let error = |message: &str| usage_err(message).with_topic(topic);
    let scoped = |refusal: CliError| refusal.with_topic(topic);
    let mut parsed = OfflineArgs {
        inputs: Vec::new(),
        json: false,
        out: None,
        output_owner: None,
        verbose: false,
        quiet: false,
    };
    let mut positional = false;
    while let Some(value) = args.next() {
        if !positional {
            match value.to_str() {
                Some("--help" | "-h") => return Err(CliError::Help(topic)),
                Some("--") => {
                    positional = true;
                    continue;
                }
                Some("--json") => {
                    once(parsed.json, "--json").map_err(scoped)?;
                    parsed.json = true;
                    continue;
                }
                Some("-v" | "--verbose") => {
                    parsed.verbose = true;
                    continue;
                }
                Some("--quiet") => {
                    parsed.quiet = true;
                    continue;
                }
                Some("-o") => {
                    once(parsed.out.is_some(), "-o").map_err(scoped)?;
                    let path = require_output_path(&mut args, "-o").map_err(scoped)?;
                    if path.as_os_str() == "-" {
                        return Err(error("-o - is unsupported; use --json for JSON on stdout"));
                    }
                    parsed.out = Some(path);
                    continue;
                }
                Some("--output-owner") => {
                    once(parsed.output_owner.is_some(), "--output-owner").map_err(scoped)?;
                    // Not `require_output_owner`: these commands do not
                    // repeat a non-UTF-8 value in the refusal.
                    let raw = args
                        .next()
                        .ok_or_else(|| error("--output-owner requires a value"))?;
                    let v = raw
                        .to_str()
                        .ok_or_else(|| error("--output-owner: invalid value: not valid UTF-8"))?;
                    parsed.output_owner = Some(
                        crate::output::parse_output_owner(v).map_err(|message| error(&message))?,
                    );
                    continue;
                }
                Some("--count-internal-calls") => return Err(error(command.internal_calls)),
                _ if value.as_bytes().starts_with(b"-") && value != "-" => {
                    return Err(error(&format!(
                        "unknown inventory {} option: {value:?}",
                        command.name
                    )));
                }
                _ => {}
            }
        }
        if value == "-" {
            return Err(error(command.stdin));
        }
        if value.is_empty() {
            return Err(error(command.empty_input));
        }
        parsed.inputs.push(PathBuf::from(value));
        if parsed.inputs.len() > command.inputs {
            return Err(error(command.wrong_count));
        }
    }
    if parsed.inputs.len() != command.inputs {
        return Err(error(command.wrong_count));
    }
    TextVerbosity::resolve(parsed.verbose, parsed.quiet).map_err(scoped)?;
    owner_needs_out(parsed.output_owner, parsed.out.as_deref()).map_err(scoped)?;
    Ok(parsed)
}

/// Offline comparison options are parsed before capture scope requirements.
pub(super) fn parse_inventory_diff(
    args: impl Iterator<Item = OsString>,
) -> Result<InventoryDiffArgs, CliError> {
    let parsed = parse_offline(
        args,
        &Offline {
            name: "diff",
            topic: HelpTopic::InventoryDiff,
            inputs: 2,
            wrong_count: "inventory diff requires exactly BEFORE and AFTER files",
            empty_input: "inventory diff requires non-empty input paths",
            stdin: "stdin is unsupported; pass two regular inventory files",
            internal_calls: "--count-internal-calls is a profile/run option; inventory diff compares saved snapshots",
        },
    )?;
    let [before, after]: [PathBuf; 2] = parsed.inputs.try_into().expect("two inputs validated");
    Ok(InventoryDiffArgs {
        before,
        after,
        json: parsed.json,
        out: parsed.out,
        output_owner: parsed.output_owner,
        verbose: parsed.verbose,
        quiet: parsed.quiet,
    })
}

/// `p11scope inventory cbom`: one saved file in, CycloneDX out.
pub(super) fn parse_inventory_cbom(
    args: impl Iterator<Item = OsString>,
) -> Result<InventoryCbomArgs, CliError> {
    let parsed = parse_offline(
        args,
        &Offline {
            name: "cbom",
            topic: HelpTopic::InventoryCbom,
            inputs: 1,
            wrong_count: "inventory cbom takes exactly one input file",
            empty_input: "inventory cbom requires a non-empty input path",
            stdin: "stdin is unsupported; pass one regular inventory or profile file",
            internal_calls: "--count-internal-calls is a profile/run option; cbom projects a saved inventory file",
        },
    )?;
    let [input]: [PathBuf; 1] = parsed.inputs.try_into().expect("one input validated");
    Ok(InventoryCbomArgs {
        input,
        json: parsed.json,
        out: parsed.out,
        output_owner: parsed.output_owner,
        verbose: parsed.verbose,
        quiet: parsed.quiet,
    })
}

/// `p11scope inventory`: capture scope/discovery options plus a duration and
/// saved JSON report. Diff parsing above never changes this capture path.
pub(super) fn parse_inventory(
    mut args: impl Iterator<Item = OsString>,
) -> Result<InventoryArgs, CliError> {
    let mut pid: Option<u32> = None;
    let mut cgroup: Option<PathBuf> = None;
    let mut system = false;
    let mut modules = Vec::new();
    let mut exclude_modules = Vec::new();
    let mut manifests = Vec::new();
    let mut prearm_modules = Vec::new();
    let mut key_operations = false;
    let mut key_sizes = false;
    let mut provider_info = false;
    let mut hooks = HookRegistry::builtin();
    let mut json = false;
    let mut max_scan_pids: Option<usize> = None;
    let mut max_gaps: Option<usize> = None;
    let mut max_endpoints: Option<u64> = None;
    let mut duration: Option<Duration> = None;
    let mut out: Option<PathBuf> = None;
    let mut output_owner: Option<(u32, u32)> = None;
    let mut dashboard = false;
    let mut event_log: Option<PathBuf> = None;
    let mut event_rotate_bytes: Option<u64> = None;
    let mut event_max_files: Option<usize> = None;
    let mut event_interval: Option<Duration> = None;
    let mut diagnostics: Option<PathBuf> = None;
    let mut diagnostics_pid: Option<u32> = None;
    let mut quiet = false;
    let mut verbose = false;
    let mut capture: Option<CaptureMode> = None;
    let mut caller_metadata: Option<CallerMetadataMode> = None;
    let mut attach_backend: Option<BackendSelection> = None;
    let mut identity_backend: Option<IdentityBackendSelection> = None;
    while let Some(a) = args.next() {
        match word(&a).as_ref() {
            "--help" | "-h" => return Err(CliError::Help(HelpTopic::Inventory)),
            "--caller-metadata" => {
                once(caller_metadata.is_some(), "--caller-metadata")?;
                let value = require_value(&mut args, "--caller-metadata")?;
                caller_metadata = Some(CallerMetadataMode::from_cli(&value)?);
            }
            value if value.starts_with("--caller-metadata=") => {
                once(caller_metadata.is_some(), "--caller-metadata")?;
                caller_metadata = Some(CallerMetadataMode::from_cli(
                    &value["--caller-metadata=".len()..],
                )?);
            }
            "--capture" => {
                once(capture.is_some(), "--capture")?;
                let v = require_value(&mut args, "--capture")?;
                capture = Some(match v.as_str() {
                    "auto" => CaptureMode::Auto,
                    "scan" => CaptureMode::Scan,
                    "native" => CaptureMode::Native,
                    _ => {
                        return Err(usage_err(format!(
                            "--capture: invalid value {v:?}: expected auto, scan or native"
                        )));
                    }
                });
            }
            "--attach-backend" => {
                once(attach_backend.is_some(), "--attach-backend")?;
                let v = require_value(&mut args, "--attach-backend")?;
                attach_backend =
                    Some(BackendSelection::from_cli(&v).map_err(|e| usage_err(format!("{e:#}")))?);
            }
            "--identity-backend" => {
                once(identity_backend.is_some(), "--identity-backend")?;
                let v = require_value(&mut args, "--identity-backend")?;
                identity_backend = Some(IdentityBackendSelection::from_cli(&v).map_err(usage_err)?);
            }
            "--pid" => {
                once(pid.is_some(), "--pid")?;
                pid = Some(require_pid(&mut args)?);
            }
            "--cgroup" => {
                once(cgroup.is_some(), "--cgroup")?;
                cgroup = Some(require_path(&mut args, "--cgroup")?);
            }
            "--system" => {
                once(system, "--system")?;
                system = true;
            }
            "--module" => modules.push(require_path(&mut args, "--module")?),
            "--exclude-module" => {
                exclude_modules.push(require_path(&mut args, "--exclude-module")?)
            }
            "--manifest" => manifests.push(require_path(&mut args, "--manifest")?),
            "--module-only" => {
                return Err(usage_err(
                    "--module-only is not supported on inventory (it is a profile/trace/run option)",
                ));
            }
            "--prearm-module" => prearm_modules.push(require_path(&mut args, "--prearm-module")?),
            "--key-operations" => key_operations = true,
            "--count-internal-calls" => {
                return Err(usage_err(
                    "--count-internal-calls is a profile/run option; inventory counts entry observations, not application calls",
                ));
            }
            "--key-sizes" => key_sizes = true,
            "--provider-info" => provider_info = true,
            "--hook-symbol" => add_hook(&mut hooks, &mut args)?,
            "--json" => json = true,
            "--quiet" => quiet = true,
            "-v" | "--verbose" => verbose = true,
            "--dashboard" => dashboard = true,
            "--event-log" => {
                once(event_log.is_some(), "--event-log")?;
                event_log = Some(require_path(&mut args, "--event-log")?);
            }
            "--diagnostics" => {
                once(diagnostics.is_some(), "--diagnostics")?;
                diagnostics = Some(require_path(&mut args, "--diagnostics")?);
            }
            "--diagnostics-pid" => {
                once(diagnostics_pid.is_some(), "--diagnostics-pid")?;
                diagnostics_pid = Some(require_positive(&mut args, "--diagnostics-pid")?);
            }
            "--event-rotate-bytes" => {
                once(event_rotate_bytes.is_some(), "--event-rotate-bytes")?;
                let v = require_value(&mut args, "--event-rotate-bytes")?;
                event_rotate_bytes = Some(parse_event_bytes(&v).map_err(|e| {
                    usage_err(format!("--event-rotate-bytes: invalid value {v:?}: {e}"))
                })?);
            }
            "--event-max-files" => {
                once(event_max_files.is_some(), "--event-max-files")?;
                event_max_files = Some(require_positive(&mut args, "--event-max-files")?);
            }
            "--event-interval" => {
                once(event_interval.is_some(), "--event-interval")?;
                event_interval = Some(require_duration(&mut args, "--event-interval")?);
            }
            "--max-scan-pids" => {
                once(max_scan_pids.is_some(), "--max-scan-pids")?;
                max_scan_pids = Some(require_positive(&mut args, "--max-scan-pids")?);
            }
            "--max-gaps" => {
                once(max_gaps.is_some(), "--max-gaps")?;
                let value = require_positive(&mut args, "--max-gaps")?;
                if value > MAX_MAX_GAPS {
                    return Err(usage_err(format!(
                        "--max-gaps must not exceed {MAX_MAX_GAPS}"
                    )));
                }
                max_gaps = Some(value);
            }
            "--max-endpoints" => {
                once(max_endpoints.is_some(), "--max-endpoints")?;
                let value = require_value(&mut args, "--max-endpoints")?;
                let endpoints = value
                    .parse::<u64>()
                    .map_err(|_| usage_err(format!("--max-endpoints: invalid number {value:?}")))?;
                // Validate usage here; the runtime retains the one resolved
                // budget before it opens any output or capture resources.
                crate::capacity::inventory_endpoint_budget(Some(endpoints)).map_err(usage_err)?;
                max_endpoints = Some(endpoints);
            }
            "--duration" => {
                once(duration.is_some(), "--duration")?;
                duration = Some(require_duration(&mut args, "--duration")?);
            }
            "-o" => {
                once(out.is_some(), "-o")?;
                out = Some(require_output_path(&mut args, "-o")?);
            }
            "--output-owner" => {
                once(output_owner.is_some(), "--output-owner")?;
                output_owner = Some(require_output_owner(&mut args)?);
            }
            other => return Err(unknown_arg(other)),
        }
    }
    let scope = resolve_scope(pid, cgroup, system, true)?;
    if out.as_deref() == Some(std::path::Path::new("-")) {
        return Err(usage_err(
            "-o - writes to stdout, which inventory does not support for its report \
             (omit -o for the text summary, or pass --json for the document on stdout; \
             the report requires a file)",
        ));
    }
    if event_log.is_none()
        && (event_rotate_bytes.is_some() || event_max_files.is_some() || event_interval.is_some())
    {
        return Err(usage_err(
            "--event-rotate-bytes/--event-max-files/--event-interval require --event-log <f.jsonl|->",
        ));
    }
    // `--event-log -` owns stdout for the JSONL stream: nothing else
    // may write there. The human text summary moves to stderr instead
    // (the runner owns that routing); the JSON document and the
    // dashboard have nowhere else to go, so they are refused, as are
    // the file-only rotation options.
    let event_stdout = event_log.as_deref() == Some(std::path::Path::new("-"));
    if event_stdout && json {
        return Err(usage_err(
            "--event-log - owns stdout, so it cannot be combined with --json \
             (the JSON document goes to stdout)",
        ));
    }
    if event_stdout && dashboard {
        return Err(usage_err(
            "--event-log - owns stdout, so it cannot be combined with --dashboard \
             (the dashboard needs the terminal)",
        ));
    }
    if event_stdout && (event_rotate_bytes.is_some() || event_max_files.is_some()) {
        return Err(usage_err(
            "--event-rotate-bytes/--event-max-files cannot be combined with --event-log - \
             (stdout is not rotated)",
        ));
    }
    if diagnostics.is_none() && diagnostics_pid.is_some() {
        return Err(usage_err(
            "--diagnostics-pid requires --diagnostics <f.jsonl>",
        ));
    }
    if diagnostics.as_deref() == Some(std::path::Path::new("-")) {
        return Err(usage_err(
            "--diagnostics does not support stdout; pass a regular file path",
        ));
    }
    let file_sink =
        out.is_some() || (!event_stdout && event_log.is_some()) || diagnostics.is_some();
    if output_owner.is_some() && !file_sink {
        return Err(usage_err(
            "--output-owner needs an output file (-o, --event-log or --diagnostics)",
        ));
    }
    if !manifests.is_empty() && capture == Some(CaptureMode::Scan) {
        return Err(usage_err("--manifest requires --capture auto or native"));
    }
    if !prearm_modules.is_empty() && capture == Some(CaptureMode::Scan) {
        return Err(usage_err(
            "--prearm-module requires --capture auto or native",
        ));
    }
    if key_operations && capture == Some(CaptureMode::Scan) {
        return Err(usage_err(
            "--key-operations requires --capture auto or native",
        ));
    }
    // P0 builds omit the length programs, so the flag refuses before
    // any other sizes check (a P0 run cannot do sizes at all).
    if key_sizes && cfg!(feature = "stub-object-attributes") {
        return Err(usage_err(
            "--key-sizes requires key-size capture (this build was made without it)",
        ));
    }
    if key_sizes && !key_operations {
        return Err(usage_err("--key-sizes requires --key-operations"));
    }
    // P0 builds omit the info programs, so the flag refuses before
    // any other provider-info check (a P0 run cannot do info at all).
    if provider_info && cfg!(feature = "stub-object-attributes") {
        return Err(usage_err(
            "--provider-info requires provider-info capture (this build was made without it)",
        ));
    }
    if provider_info && capture == Some(CaptureMode::Scan) {
        return Err(usage_err(
            "--provider-info requires --capture auto or native",
        ));
    }
    if diagnostics.is_some() && capture == Some(CaptureMode::Scan) {
        return Err(usage_err("--diagnostics requires --capture auto or native"));
    }
    // D3d: identity selection affects system inventory only. An explicit
    // value under --pid or --cgroup is refused by name; the implicit
    // default elsewhere loads nothing and emits no field.
    if identity_backend.is_some() && !matches!(scope, ScopeArg::System) {
        let with = match &scope {
            ScopeArg::Pid(_) => "--pid",
            ScopeArg::Cgroup(_) => "--cgroup",
            ScopeArg::System => unreachable!("system scope accepts identity selection"),
        };
        return Err(usage_err(format!(
            "--identity-backend cannot be used with {with} (system inventory only; \
             use inventory --system)"
        )));
    }
    TextVerbosity::resolve(verbose, quiet)?;
    Ok(InventoryArgs {
        scope,
        modules,
        exclude_modules,
        manifests,
        prearm_modules,
        key_operations,
        key_sizes,
        provider_info,
        hooks,
        json,
        max_scan_pids,
        max_gaps,
        max_endpoints,
        duration,
        out,
        output_owner,
        dashboard,
        event_log,
        event_rotate_bytes,
        event_max_files,
        event_interval,
        diagnostics,
        diagnostics_pid,
        quiet,
        verbose,
        capture: capture.unwrap_or(CaptureMode::Auto),
        caller_metadata: caller_metadata.unwrap_or_default(),
        attach_backend: attach_backend.unwrap_or_default(),
        identity_backend_explicit: identity_backend.is_some(),
        identity_backend: identity_backend.unwrap_or_default(),
    })
}
