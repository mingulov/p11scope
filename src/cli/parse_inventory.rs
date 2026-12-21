//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/cli.rs

use super::*;

/// Offline comparison options are parsed before capture scope requirements.
pub(super) fn parse_inventory_diff(
    mut args: impl Iterator<Item = OsString>,
) -> Result<InventoryDiffArgs, CliError> {
    let error = |message: &str| usage_err(message).with_topic(HelpTopic::InventoryDiff);
    let mut inputs = Vec::new();
    let mut json = false;
    let mut out = None;
    let mut output_owner: Option<(u32, u32)> = None;
    let mut verbose = false;
    let mut quiet = false;
    let mut positional = false;
    while let Some(value) = args.next() {
        if !positional {
            match value.to_str() {
                Some("--help" | "-h") => return Err(CliError::Help(HelpTopic::InventoryDiff)),
                Some("--") => {
                    positional = true;
                    continue;
                }
                Some("--json") => {
                    if json {
                        return Err(error("--json given twice"));
                    }
                    json = true;
                    continue;
                }
                Some("-v" | "--verbose") => {
                    verbose = true;
                    continue;
                }
                Some("--quiet") => {
                    quiet = true;
                    continue;
                }
                Some("-o") => {
                    if out.is_some() {
                        return Err(error("-o given twice"));
                    }
                    let path = args.next().ok_or_else(|| error("-o requires a path"))?;
                    if path == "-" {
                        return Err(error("-o - is unsupported; use --json for JSON on stdout"));
                    }
                    if path.is_empty() || path.as_bytes().starts_with(b"-") {
                        return Err(error("-o requires a path (prefix a leading dash with ./)"));
                    }
                    out = Some(PathBuf::from(path));
                    continue;
                }
                Some("--output-owner") => {
                    if output_owner.is_some() {
                        return Err(error("--output-owner given twice"));
                    }
                    let raw = args
                        .next()
                        .ok_or_else(|| error("--output-owner requires a value"))?;
                    let v = raw
                        .to_str()
                        .ok_or_else(|| error("--output-owner: invalid value: not valid UTF-8"))?;
                    output_owner = Some(
                        crate::output::parse_output_owner(v).map_err(|message| error(&message))?,
                    );
                    continue;
                }
                Some("--count-internal-calls") => {
                    return Err(error(
                        "--count-internal-calls is a profile/run option; inventory diff compares saved snapshots",
                    ));
                }
                _ if value.as_bytes().starts_with(b"-") && value != "-" => {
                    return Err(error(&format!("unknown inventory diff option: {value:?}")));
                }
                _ => {}
            }
        }
        if value == "-" {
            return Err(error(
                "stdin is unsupported; pass two regular inventory files",
            ));
        }
        if value.is_empty() {
            return Err(error("inventory diff requires non-empty input paths"));
        }
        inputs.push(PathBuf::from(value));
        if inputs.len() > 2 {
            return Err(error(
                "inventory diff requires exactly BEFORE and AFTER files",
            ));
        }
    }
    if inputs.len() != 2 {
        return Err(error(
            "inventory diff requires exactly BEFORE and AFTER files",
        ));
    }
    TextVerbosity::resolve(verbose, quiet)
        .map_err(|error| error.with_topic(HelpTopic::InventoryDiff))?;
    let after = inputs.pop().expect("two input paths validated");
    let before = inputs.pop().expect("two input paths validated");
    if output_owner.is_some() && out.is_none() {
        return Err(error(
            "--output-owner needs -o <file> (it trusts the report's directories and hands the report over)",
        ));
    }
    Ok(InventoryDiffArgs {
        before,
        after,
        json,
        out,
        output_owner,
        verbose,
        quiet,
    })
}

/// `p11scope inventory cbom`: one saved file in, CycloneDX out.
/// Mirrors the diff option shape; parsing here never changes the
/// capture path below.
pub(super) fn parse_inventory_cbom(
    mut args: impl Iterator<Item = OsString>,
) -> Result<InventoryCbomArgs, CliError> {
    let error = |message: &str| usage_err(message).with_topic(HelpTopic::InventoryCbom);
    let mut input = None;
    let mut json = false;
    let mut out = None;
    let mut output_owner: Option<(u32, u32)> = None;
    let mut verbose = false;
    let mut quiet = false;
    let mut positional = false;
    while let Some(value) = args.next() {
        if !positional {
            match value.to_str() {
                Some("--help" | "-h") => return Err(CliError::Help(HelpTopic::InventoryCbom)),
                Some("--") => {
                    positional = true;
                    continue;
                }
                Some("--json") => {
                    if json {
                        return Err(error("--json given twice"));
                    }
                    json = true;
                    continue;
                }
                Some("-v" | "--verbose") => {
                    verbose = true;
                    continue;
                }
                Some("--quiet") => {
                    quiet = true;
                    continue;
                }
                Some("-o") => {
                    if out.is_some() {
                        return Err(error("-o given twice"));
                    }
                    let path = args.next().ok_or_else(|| error("-o requires a path"))?;
                    if path == "-" {
                        return Err(error("-o - is unsupported; use --json for JSON on stdout"));
                    }
                    if path.is_empty() || path.as_bytes().starts_with(b"-") {
                        return Err(error("-o requires a path (prefix a leading dash with ./)"));
                    }
                    out = Some(PathBuf::from(path));
                    continue;
                }
                Some("--output-owner") => {
                    if output_owner.is_some() {
                        return Err(error("--output-owner given twice"));
                    }
                    let raw = args
                        .next()
                        .ok_or_else(|| error("--output-owner requires a value"))?;
                    let v = raw
                        .to_str()
                        .ok_or_else(|| error("--output-owner: invalid value: not valid UTF-8"))?;
                    output_owner = Some(
                        crate::output::parse_output_owner(v).map_err(|message| error(&message))?,
                    );
                    continue;
                }
                Some("--count-internal-calls") => {
                    return Err(error(
                        "--count-internal-calls is a profile/run option; cbom projects a saved inventory file",
                    ));
                }
                _ if value.as_bytes().starts_with(b"-") && value != "-" => {
                    return Err(error(&format!("unknown inventory cbom option: {value:?}")));
                }
                _ => {}
            }
        }
        if value == "-" {
            return Err(error(
                "stdin is unsupported; pass one regular inventory or profile file",
            ));
        }
        if value.is_empty() {
            return Err(error("inventory cbom requires a non-empty input path"));
        }
        if input.is_some() {
            return Err(error("inventory cbom takes exactly one input file"));
        }
        input = Some(PathBuf::from(value));
    }
    let Some(input) = input else {
        return Err(error("inventory cbom takes exactly one input file"));
    };
    TextVerbosity::resolve(verbose, quiet)
        .map_err(|error| error.with_topic(HelpTopic::InventoryCbom))?;
    if output_owner.is_some() && out.is_none() {
        return Err(error(
            "--output-owner needs -o <file> (it trusts the report's directories and hands the report over)",
        ));
    }
    Ok(InventoryCbomArgs {
        input,
        json,
        out,
        output_owner,
        verbose,
        quiet,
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
    let mut forwarding_modules = Vec::new();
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
                if caller_metadata.is_some() {
                    return Err(usage_err("--caller-metadata given twice"));
                }
                let value = require_value(&mut args, "--caller-metadata")?;
                caller_metadata = Some(CallerMetadataMode::from_cli(&value)?);
            }
            value if value.starts_with("--caller-metadata=") => {
                if caller_metadata.is_some() {
                    return Err(usage_err("--caller-metadata given twice"));
                }
                caller_metadata = Some(CallerMetadataMode::from_cli(
                    &value["--caller-metadata=".len()..],
                )?);
            }
            "--capture" => {
                if capture.is_some() {
                    return Err(usage_err("--capture given twice"));
                }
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
                if attach_backend.is_some() {
                    return Err(usage_err("--attach-backend given twice"));
                }
                let v = require_value(&mut args, "--attach-backend")?;
                attach_backend =
                    Some(BackendSelection::from_cli(&v).map_err(|e| usage_err(format!("{e:#}")))?);
            }
            "--identity-backend" => {
                if identity_backend.is_some() {
                    return Err(usage_err("--identity-backend given twice"));
                }
                let v = require_value(&mut args, "--identity-backend")?;
                identity_backend = Some(IdentityBackendSelection::from_cli(&v).map_err(usage_err)?);
            }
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
            "--forwarding-module" => {
                forwarding_modules.push(require_path(&mut args, "--forwarding-module")?)
            }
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
                if event_log.is_some() {
                    return Err(usage_err("--event-log given twice"));
                }
                event_log = Some(require_path(&mut args, "--event-log")?);
            }
            "--diagnostics" => {
                if diagnostics.is_some() {
                    return Err(usage_err("--diagnostics given twice"));
                }
                diagnostics = Some(require_path(&mut args, "--diagnostics")?);
            }
            "--diagnostics-pid" => {
                if diagnostics_pid.is_some() {
                    return Err(usage_err("--diagnostics-pid given twice"));
                }
                let value = require_value(&mut args, "--diagnostics-pid")?;
                let pid = value.parse::<u32>().map_err(|_| {
                    usage_err(format!("--diagnostics-pid: invalid number {value:?}"))
                })?;
                if pid == 0 {
                    return Err(usage_err("--diagnostics-pid must be greater than zero"));
                }
                diagnostics_pid = Some(pid);
            }
            "--event-rotate-bytes" => {
                if event_rotate_bytes.is_some() {
                    return Err(usage_err("--event-rotate-bytes given twice"));
                }
                let v = require_value(&mut args, "--event-rotate-bytes")?;
                event_rotate_bytes = Some(parse_event_bytes(&v).map_err(|e| {
                    usage_err(format!("--event-rotate-bytes: invalid value {v:?}: {e}"))
                })?);
            }
            "--event-max-files" => {
                if event_max_files.is_some() {
                    return Err(usage_err("--event-max-files given twice"));
                }
                let v = require_value(&mut args, "--event-max-files")?;
                let value = v
                    .parse::<usize>()
                    .map_err(|_| usage_err(format!("--event-max-files: invalid number {v:?}")))?;
                if value == 0 {
                    return Err(usage_err("--event-max-files must be greater than zero"));
                }
                event_max_files = Some(value);
            }
            "--event-interval" => {
                if event_interval.is_some() {
                    return Err(usage_err("--event-interval given twice"));
                }
                let v = require_value(&mut args, "--event-interval")?;
                let value = parse_duration(&v).map_err(|e| {
                    usage_err(format!("--event-interval: invalid value {v:?}: {e}"))
                })?;
                if value.is_zero() {
                    return Err(usage_err("--event-interval must be greater than zero"));
                }
                event_interval = Some(value);
            }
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
            "--max-gaps" => {
                if max_gaps.is_some() {
                    return Err(usage_err("--max-gaps given twice"));
                }
                let v = require_value(&mut args, "--max-gaps")?;
                let value = v
                    .parse::<usize>()
                    .map_err(|_| usage_err(format!("--max-gaps: invalid number {v:?}")))?;
                if value == 0 {
                    return Err(usage_err("--max-gaps must be greater than zero"));
                }
                if value > MAX_MAX_GAPS {
                    return Err(usage_err(format!(
                        "--max-gaps must not exceed {MAX_MAX_GAPS}"
                    )));
                }
                max_gaps = Some(value);
            }
            "--max-endpoints" => {
                if max_endpoints.is_some() {
                    return Err(usage_err("--max-endpoints given twice"));
                }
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
                if duration.is_some() {
                    return Err(usage_err("--duration given twice"));
                }
                let v = require_value(&mut args, "--duration")?;
                let value = parse_duration(&v)
                    .map_err(|e| usage_err(format!("--duration: invalid value {v:?}: {e}")))?;
                if value.is_zero() {
                    return Err(usage_err("--duration must be greater than zero"));
                }
                duration = Some(value);
            }
            "-o" => {
                if out.is_some() {
                    return Err(usage_err("-o given twice"));
                }
                out = Some(require_path(&mut args, "-o")?);
            }
            "--output-owner" => {
                if output_owner.is_some() {
                    return Err(usage_err("--output-owner given twice"));
                }
                let v = require_value(&mut args, "--output-owner")?;
                output_owner = Some(crate::output::parse_output_owner(&v).map_err(usage_err)?);
            }
            other => return Err(unknown_arg(other)),
        }
    }
    let selected = usize::from(pid.is_some()) + usize::from(cgroup.is_some()) + usize::from(system);
    if selected > 1 {
        return Err(usage_err(
            "--pid, --cgroup, and --system are mutually exclusive",
        ));
    }
    let scope = match (pid, cgroup, system) {
        (Some(pid), None, false) => ScopeArg::Pid(pid),
        (None, Some(path), false) => ScopeArg::Cgroup(path),
        (None, None, true) => ScopeArg::System,
        (None, None, false) => {
            return Err(usage_err(
                "inventory requires --pid <n>, --cgroup <path>, or --system",
            ));
        }
        _ => unreachable!("mutual exclusion returns above"),
    };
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
        forwarding_modules,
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
