//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

/// `profile` and `trace` against an external target: install the stop
/// flag first, then decide the policy, run the preflights, discover
/// and pin what is in scope, and run the same loop `run` runs — with
/// no owned child, so no pause is ever possible.
pub fn capture(a: &CaptureArgs) -> Result<()> {
    capture_with_host(a, &crate::attach::require_multi_capable_host)
}

/// Attach-start context for every failure except the already-complete
/// missing-process line, which passes through untouched.
pub(super) fn attach_session_context(error: anyhow::Error) -> anyhow::Error {
    if error.is::<crate::process::MissingNamedProcess>() {
        error
    } else {
        error.context("starting attach session")
    }
}

/// The never-stop fallback when the named pid's view will not open but
/// the pid may still be alive: name the cause and the degraded mode.
/// States the fallback, never the outcome — a later failure can still
/// abort before any report, so this must not promise one.
pub(super) fn named_view_open_fallback_line(pid: u32, error: &str) -> String {
    format!("p11scope: --pid {pid}: {error}; continuing without the named process view")
}

pub(super) fn capture_with_host(
    a: &CaptureArgs,
    host: &dyn Fn() -> crate::attach::MultiHostVerdict,
) -> Result<()> {
    // M-1: own Ctrl-C/SIGTERM/SIGHUP on the first line, before the
    // policy checks, the preflights, the host capability probe (which
    // loads BPF and can take a noticeable slice of startup), the `-o`
    // temp file, and discovery. Only process start through argument
    // parsing and the pre-install checks in `main` (CLI parsing, the
    // capability drop, validations, dispatch) precedes it. A default
    // disposition there would strand the temp files, and an inherited
    // SIG_IGN (a backgrounded launch ignores SIGINT) would lose a
    // stop landing before the handler is installed: the run would
    // then run on until `--duration` ends instead of exiting promptly
    // (without a duration it waits for a provider until one arrives).
    // A stop that lands before the attach is honoured just after
    // discovery (which cannot be interrupted part-way), by returning
    // an error that drops the sink.
    let stop = install_stop_flag()?;
    let kind = a.kind;
    refuse_if_interrupted_at_stage(&stop, StartupStage::Policy)?;
    let policy = capture_policy(
        kind,
        a.metrics,
        a.unsafe_requested,
        a.counter_mode,
        a.track_short_lived,
        a.select_endpoint.as_deref(),
    )?;
    refuse_if_interrupted_at_stage(&stop, StartupStage::Pidns)?;
    if let Some(warning) = pid_namespace_preflight(&a.scope, crate::pidns::numbering())? {
        emit_capture_diagnostic(&warning);
    }
    if let Some(line) = crate::pidns::container_only_warning_live(crate::pidns::numbering()) {
        emit_capture_diagnostic(&line);
    }
    refuse_if_interrupted_at_stage(&stop, StartupStage::NamedView)?;
    let (scope, named_view) = match &a.scope {
        ScopeArg::Pid(p) => {
            // Never-stop: a named pid that exits before the view opens
            // reports an empty PARTIAL plan via discovery (which gaps the
            // race like a cgroup member) instead of aborting with no report.
            match ProcessView::open(ProcessViewId(0), *p) {
                Ok(view) => (Scope::Pid(*p), Some(view)),
                Err(error) => {
                    // A pid with no live process fails here with the one
                    // operator line: attach would refuse it below anyway.
                    if crate::process::generation_gone(*p) {
                        return Err(crate::process::MissingNamedProcess { pid: *p }.into());
                    }
                    emit_capture_diagnostic(&named_view_open_fallback_line(*p, &error));
                    (Scope::Pid(*p), None)
                }
            }
        }
        ScopeArg::Cgroup(c) => (scope::capture_cgroup(c)?, None),
        // No named view and no cgroup path: discovery sweeps /proc itself.
        ScopeArg::System => (Scope::System, None),
    };
    refuse_if_interrupted_at_stage(&stop, StartupStage::HostProbe)?;
    let _host = host()?;
    match (kind, a.duration) {
        (Kind::Trace, None) => emit_capture_diagnostic(&no_duration_notice()),
        (Kind::Profile, None) => emit_capture_diagnostic(&no_profile_duration_notice()),
        _ => {}
    }
    warn_unsafe_policy(policy);
    refuse_if_interrupted_at_stage(&stop, StartupStage::UretprobePreflight)?;
    let return_admission = preflight_uretprobe_hazard(
        match &a.scope {
            ScopeArg::Pid(pid) => Some(*pid),
            ScopeArg::Cgroup(_) | ScopeArg::System => None,
        },
        a.allow_confined_uretprobe,
    )?;
    let accepted = return_admission.override_reason().map(str::to_owned);
    let accepted_uretprobe_risk = accepted.is_some();
    // Durable, not just stderr (SYSPLAN residual F-01): the override flag +
    // hazard reason travel with the evidence this capture renders.
    let uretprobe_override = accepted.map(|reason| render::UretprobeOverride {
        flag: "--allow-uretprobe-on-confined-target",
        reason,
    });
    // Before the discovery scan: a bad `-o` path must fail fast (F-Scale-6)
    // instead of after a scan — and still before any probe is on. The profile
    // sink stays an atomically-published temp file; opening it early only
    // moves the trust failure earlier.
    let out = OutputSink::open(kind, a.out.as_deref(), a.out_is_stdout)?;
    // Capture-process resource baseline, before the discovery scan charges
    // its first byte: threaded to the loops as the timeline's start point.
    let resource_start = crate::timing::read_resource_sample();
    // FD wall (scan-1k guard): one pidfd per retained view plus the fixed
    // BPF/pin set crosses soft 1024 at ~700 views, killing fanotify and
    // later attaches with EMFILE. Raise soft to hard before the scan opens
    // anything; the effective value is a -v line, never a fatal.
    let nofile = crate::fd_budget::raise_nofile_soft_to_hard();
    if capture_diagnostics_on() {
        emit_capture_diagnostic(&crate::fd_budget::nofile_startup_line(&nofile));
    }
    // The slow startup (discovery scan, then attach) follows: one
    // stderr line first so the run never looks hung. After the fast
    // fail-fast checks above, before the first slow step.
    emit_capture_diagnostic(&capture_starting_line());
    let cancel = stop.cancel_flag();
    refuse_if_interrupted_at_stage(&stop, StartupStage::Discovery)?;
    let discovered = Engine::discover_with_cancel(a, &scope, named_view, &cancel);
    refuse_if_interrupted_before_attach(&stop)?;
    let mut engine = discovered?;
    engine.retain_return_probe_admission(return_admission);
    // 7.10b: arm extensive mode before the session publishes its
    // CONFIG bit; inventory never reaches this flow. Counter policies
    // never arm (the CLI combination already refused). The engine
    // splits the gap and PID consumers by scope itself; profile/trace
    // captures have no owned target.
    engine.arm_extensive(
        extensive_effective(a.track_short_lived, policy),
        policy,
        None,
    );
    // Kernel file-open learning: the fanotify drain proves opened
    // files on held bytes for system scope; first loads of brand-new
    // providers stay a named gap, later runs are caught. Detailed
    // policies only: aggregate metrics and counter captures keep
    // their existing gaps and pay no fanotify cost. Armed before the
    // session starts so the group and its filesystem marks exist
    // under the startup grant; the reader thread spawns only after
    // the post-setup capability shed (below), so it never retains
    // the transient CAP_SYS_ADMIN. Other scopes and an unavailable
    // drain keep ordinary discovery.
    if file_learning_armed(policy) {
        engine.start_file_learning();
    }
    // Zero modules is not an error (spec §4.10): the capture still runs, still
    // writes its report, and says here how to find out why it found nothing.
    // A named pid that died after scope resolution fails below with the one
    // missing-process line instead; the hint would only restate it.
    let named_pid_gone =
        matches!(&a.scope, ScopeArg::Pid(pid) if crate::process::generation_gone(*pid));
    if engine.plan().modules.is_empty() && !named_pid_gone {
        // DR-K8S-5: a nested observer that found nothing cannot tell "no
        // providers" from "providers only on the invisible host" — but
        // an idle node at start is normal (pods arrive later), so a
        // --system capture still proceeds as an ordinary empty capture
        // (PARTIAL with the pid_namespace cause) and watches for
        // late providers. Only --pid (which can never match) and a
        // --cgroup capture with an unproven member refuse by name
        // (nonzero, no report); a proven --cgroup emptiness ends as an
        // ordinary empty capture naming its proof.
        let what = match &a.scope {
            ScopeArg::Pid(pid) => format!("--pid {pid}"),
            ScopeArg::Cgroup(_) => "a --cgroup capture".to_string(),
            ScopeArg::System => "a --system capture".to_string(),
        };
        refuse_nested_empty_capture_for_scope(crate::pidns::numbering(), &a.scope, &what, &engine)?;
    }
    let empty_hint =
        (engine.plan().modules.is_empty() && !named_pid_gone).then(|| match &a.scope {
            ScopeArg::Cgroup(path) if cgroup_empty_proof(&a.scope, &engine) => {
                proven_cgroup_empty_hint(path, engine.scanned_view_count())
            }
            _ => empty_plan_hint(&a.scope, engine.plan()),
        });
    for line in capture_start_hint_lines(empty_hint, named_pid_gone, &engine.plan().skipped) {
        emit_capture_diagnostic(&line);
    }
    let mut session = engine
        .start_session(policy, a.ring_bytes, a.attach_backend)
        .map_err(attach_session_context)?;
    session
        .drop_post_setup_capabilities(false)
        .map_err(|error| anyhow::anyhow!("post-setup capability drop: {error}"))?;
    // The learn reader spawns only now, with this thread's post-shed
    // capability sets: a pre-shed spawn would keep the transient
    // CAP_SYS_ADMIN for the whole capture (capabilities are
    // per-thread). Marks were placed at arming and keep delivering.
    engine.begin_file_learning_drain();
    run_loop(
        &mut engine,
        &mut session,
        &scope,
        kind,
        policy,
        a.duration,
        a.max_events,
        out,
        &stop,
        None,
        a.drain_interval,
        a.ring_bytes,
        uretprobe_override,
        resource_start,
        a.select_endpoint.as_deref(),
        None,
    )?;
    // A non-child's exit and explicit risk acceptance are observable facts.
    // Neither establishes its seccomp state, an affected kernel, or causation.
    if accepted_uretprobe_risk && engine.expected_target_exit() {
        emit_capture_diagnostic(
            "p11scope: WARNING: the target exited during this capture after return-probe \
             risk was explicitly accepted. A non-child's exit status is unavailable; this \
             does not establish whether return probes caused the exit. See the recorded \
             override reason for the assessed risk",
        );
    }
    Ok(())
}

/// A stop signal observed before the capture attached ends startup with an
/// error naming it (M-1): nothing was captured, so there is no report to
/// write, and returning drops the `-o` sink, which removes its temp file (or
/// a trace file it created) and leaves a previous file untouched. Once the
/// session is attached, the capture loop's own stop path takes over and
/// publishes the report as usual.
/// A stop that landed before the attach, honored after discovery:
/// typed so tests match the refusal rather than its text (NB2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StartupInterrupted {
    pub signal: libc::c_int,
}

impl std::fmt::Display for StartupInterrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "interrupted by {} during startup, before anything was attached: nothing was \
             captured and no report was written",
            stop_signal_name(self.signal)
        )
    }
}

impl std::error::Error for StartupInterrupted {}

pub(super) fn refuse_if_interrupted_before_attach(stop: &SignalState) -> Result<()> {
    match stop.first_signal() {
        None => Ok(()),
        Some(signal) => Err(StartupInterrupted { signal }.into()),
    }
}

/// A stop observed at a named slow startup stage ends startup with
/// the same named error: nothing was captured, so there is no report
/// to write. Every stage maps to that one error and the ordering test
/// pins each call site, which is what would catch a missing check —
/// the exhaustive match alone would not.
pub(super) fn refuse_if_interrupted_at_stage(
    stop: &SignalState,
    stage: StartupStage,
) -> Result<()> {
    match stage {
        StartupStage::Policy
        | StartupStage::Pidns
        | StartupStage::NamedView
        | StartupStage::HostProbe
        | StartupStage::UretprobePreflight
        | StartupStage::Discovery => refuse_if_interrupted_before_attach(stop),
    }
}

/// The no-duration notice (SYSPLAN residual F-17): "until interrupted" is
/// only half the story — the event cap still applies, so the notice names
/// the effective default rather than promising unbounded streaming.
pub(super) fn no_duration_notice() -> String {
    format!(
        "p11scope: no --duration given; trace streams until interrupted (Ctrl-C) or the \
         process exits (event cap still applies: default {DEFAULT_TRACE_MAX_EVENTS} events, \
         --max-events to change)"
    )
}

/// The profile counterpart: no event cap applies to an aggregate
/// capture, so the notice only names the interrupt that ends it.
pub(super) fn no_profile_duration_notice() -> String {
    "p11scope: no --duration given; profile captures until interrupted (Ctrl-C) or the \
     process exits"
        .to_string()
}

/// 7.10b widening: whether `--track-short-lived` actually arms the
/// kernel exe-identity read for this capture. The read is granted on
/// every Detailed (non-counter) lane and scope that publishes a hint:
/// profile, trace and metrics lanes over cgroup/system scopes (gap
/// splits) and over exact-PID scope, including owned `run` (the PID
/// target-exec split). Counter policies never arm (the CLI
/// combination already refused); inventory never reaches this flow.
pub(crate) fn extensive_effective(track_short_lived: bool, policy: CapturePolicy) -> bool {
    track_short_lived && policy.allows_track_short_lived()
}

/// Kernel file-open learning arms only under detailed policies:
/// aggregate metrics and counter captures publish no per-file
/// discovery records for a learned file to join, so they keep their
/// existing short-lived gaps and pay no fanotify cost.
pub(crate) fn file_learning_armed(policy: CapturePolicy) -> bool {
    matches!(
        policy,
        CapturePolicy::Allowlisted | CapturePolicy::UnsafeUnvalidatedMetadata
    )
}

/// 7.10b: the owned-`run` extensive-arm decision: whether the flag is
/// effective under this policy, plus the direct child as the explicit
/// owned target (which arms the PID target-exec consumer for the child
/// even under the run-tree cgroup scope; it never arms the gap
/// consumer). The run arm site passes both through to
/// `engine.arm_extensive` unchanged.
pub(super) fn owned_extensive_arm(
    track_short_lived: bool,
    policy: CapturePolicy,
    pid: u32,
) -> (bool, Option<u32>) {
    (extensive_effective(track_short_lived, policy), Some(pid))
}

pub(crate) fn capture_policy(
    kind: Kind,
    metrics: bool,
    unsafe_requested: bool,
    counter_mode: Option<p11scope_ebpf_common::CounterMode>,
    track_short_lived: bool,
    select_endpoint: Option<&str>,
) -> Result<CapturePolicy> {
    // 6.15: endpoint selection details a counter broad only. The CLI
    // refuses this first; the policy re-checks so no programmatic
    // caller can arm a selection the driver cannot resolve.
    if select_endpoint.is_some() && counter_mode.is_none() {
        anyhow::bail!(
            "--select-endpoint requires --counter-mode counts|timestamps|latency on --mode metrics"
        );
    }
    if let Some(mode) = counter_mode {
        if kind != Kind::Profile || !metrics {
            anyhow::bail!(
                "--counter-mode {} requires --mode metrics on profile or run",
                mode.name()
            );
        }
        if unsafe_requested {
            anyhow::bail!("--counter-mode cannot be combined with --unsafe-unvalidated-metadata");
        }
        // 6.14 Option B: extensive mode arms Detailed captures only.
        // Refused by name before build/flavor checks so no counter
        // session can ever arm the exe-identity read.
        if track_short_lived {
            anyhow::bail!(
                "--track-short-lived cannot be combined with --counter-mode {}: \
                 extensive mode arms Detailed captures only",
                mode.name()
            );
        }
        // Builds without counter objects (SMALL) refuse here by
        // name: the statics are empty there, and preparation never runs
        // to refuse instead.
        if let Err(refusal) = crate::attach::counter_banks::check_counter_build(
            env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        ) {
            anyhow::bail!("{refusal}");
        }
        // The bytes rule before discovery: the counter object's own flavor,
        // so stale bytes refuse before any scan or attach.
        crate::attach::checked_counter_flavor(
            mode,
            crate::attach::counter_banks::counter_object_for_mode(mode),
        )?;
        return Ok(CapturePolicy::Counter(mode));
    }
    let mode = match (kind, metrics) {
        (Kind::Trace, _) => "trace",
        (Kind::Profile, true) => "metrics",
        (Kind::Profile, false) => "profile",
    };
    // The bytes rule before anything else runs: a stale or mismatched
    // embedded object refuses here with both values named.
    let flavor = crate::attach::checked_embedded_flavor()?;
    CapturePolicy::from_cli(mode, unsafe_requested, flavor.unsafe_present)
}

/// Picks the loop `kind` selects. The only place either loop is entered, so
/// there is exactly one profile loop and one trace loop in this binary.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_loop(
    engine: &mut Engine,
    session: &mut Session,
    scope: &Scope,
    kind: Kind,
    policy: CapturePolicy,
    duration: Option<Duration>,
    max_events: Option<u64>,
    out: OutputSink,
    interrupted: &SignalState,
    owned: Option<&mut Owned>,
    drain_interval: Option<Duration>,
    ring_bytes: Option<u32>,
    uretprobe_override: Option<render::UretprobeOverride>,
    resource_start: crate::timing::ResourceSample,
    select_endpoint: Option<&str>,
    owned_command: Option<&str>,
) -> Result<render::Evidence> {
    report_attach_failures(session);
    // Authoritative attach stamp (T2, G-14): the session is fully attached
    // on every path that reaches a loop; later discovery-driven attaches
    // do not re-stamp it.
    session.note_attach_complete();
    // A live discovery frame checks the operator's stop between work items
    // and defers the rest, so the loop's end check comes sooner (H-1).
    engine.set_cancel_flag(interrupted.stop_token());
    let drain = resolve_drain_cadence(kind, drain_interval);
    let evidence = match kind {
        Kind::Profile => {
            let out = match out {
                OutputSink::Profile(file) => Some(*file),
                _ => None,
            };
            let counter_inputs = counter_inputs_for_capture(policy, engine);
            capture_profile(
                engine,
                session,
                scope,
                policy,
                duration,
                out,
                interrupted,
                owned,
                drain,
                ring_bytes,
                uretprobe_override,
                resource_start,
                counter_inputs,
                select_endpoint,
            )
        }
        Kind::Trace => {
            let (out, stdout_is_file) = match out {
                OutputSink::Trace(file) => (Some(file), false),
                OutputSink::TraceStdout => (None, true),
                _ => (None, false),
            };
            capture_trace(
                engine,
                session,
                scope,
                policy,
                duration,
                max_events,
                out,
                stdout_is_file,
                interrupted,
                owned,
                drain,
                ring_bytes,
                uretprobe_override,
                resource_start,
                owned_command,
            )
        }
    };
    // U-19: flush the live discovery-noise summary on every exit, a failed
    // or second-signal-abandoned capture included, before its error returns.
    engine.report_discovery_noise();
    evidence
}

/// Test-only profile loop over an already-started Engine/Session: the
/// privileged CLI cells inject discovery (the counter fixture exports no
/// PKCS#11 surface for real discovery), then run this real loop to `-o`
/// JSON. Production `capture()` runs the same `run_loop` after real
/// discovery.
#[cfg(test)]
pub(crate) fn run_profile_loop_for_test(
    engine: &mut Engine,
    session: &mut Session,
    scope: &Scope,
    policy: CapturePolicy,
    duration: Duration,
    out_path: &std::path::Path,
    select_endpoint: Option<&str>,
) -> Result<render::Evidence> {
    let stop = SignalState::new();
    let out = OutputSink::open(Kind::Profile, Some(out_path), false)?;
    let resource_start = crate::timing::read_resource_sample();
    run_loop(
        engine,
        session,
        scope,
        Kind::Profile,
        policy,
        Some(duration),
        None,
        out,
        &stop,
        None,
        None,
        None,
        None,
        resource_start,
        select_endpoint,
        None,
    )
}

pub(super) fn pause_failure(error: PauseError) -> anyhow::Error {
    anyhow!("pause: {error}")
}

/// The one narrow public production facade `p11scope run` uses: it owns the
/// child from fork to reap (or to a deliberate still-running hand-off),
/// applies the pause policy, runs live discovery and the capture loop, and
/// writes the final artifact.
pub fn run_owned(args: &RunArgs) -> Result<OwnedRunOutcome> {
    let stop = install_stop_flag()?;
    let outcome = run_owned_inner(args, stop.clone());
    match (args.pause, outcome) {
        // `always` never falls back to a successful unpaused run: whatever
        // could not be completed, the refusal says pause was required.
        (cli::PausePolicy::Always, Err(error)) => Err(always_wrap(&stop, error)),
        (_, outcome) => outcome,
    }
}

/// Names the `always` failure for what it was: a signalled run was
/// interrupted mid-capture, only an unsignalled one refused.
pub(super) fn always_wrap(interrupted: &SignalState, error: anyhow::Error) -> anyhow::Error {
    if let Some(signal) = interrupted.first_signal() {
        return error.context(format!(
            "run --pause always: interrupted by {} while pause protection was active",
            stop_signal_name(signal)
        ));
    }
    error.context(
        "run --pause always: required pause protection could not be completed, so the run \
         refused rather than capturing unpaused",
    )
}

pub(super) fn stop_signal_name(signal: libc::c_int) -> String {
    match signal {
        libc::SIGINT => "SIGINT".to_string(),
        libc::SIGTERM => "SIGTERM".to_string(),
        other => format!("signal {other}"),
    }
}

pub(super) fn run_owned_inner(args: &RunArgs, stop: Arc<SignalState>) -> Result<OwnedRunOutcome> {
    run_owned_inner_with_host(args, stop, &crate::attach::require_multi_capable_host)
}

/// Settles an owned-run pause preflight: success passes the coordinator
/// through; an `auto` failure degrades to one counted partial attempt (the
/// child runs free); any other failure propagates to the caller, which
/// fails the run (and, for `always`, names the refusal).
pub(super) fn settle_pause_preflight(
    policy: cli::PausePolicy,
    preflight: Result<PauseCoordinator, anyhow::Error>,
    pid: u32,
    generation: u64,
) -> Result<PauseCoordinator, anyhow::Error> {
    match preflight {
        Ok(coordinator) => Ok(coordinator),
        Err(error) if policy == cli::PausePolicy::Auto => {
            // Best effort: an `auto` preflight that cannot even start
            // degrades to an unpaused run with one counted partial
            // attempt, never a dead child. `always` still refuses below.
            emit_capture_diagnostic(&format!(
                "p11scope: pause: {}; the capture continues unpaused and reports pause: partial",
                render::escape_controls(&error.to_string())
            ));
            Ok(PauseCoordinator::degraded_auto(pid, generation))
        }
        Err(error) => Err(error),
    }
}

/// Starts the run-tree first-map stop hooks on the run's cgroup scope.
/// A load refusal keeps the run (learning still covers later mappers)
/// and files the named backstop-unavailable gap: descendants ran
/// without first-map protection, with no call count claimed.
pub(super) fn start_run_member_stops(
    engine: &mut Engine,
    dir: &File,
    tree: crate::attach::member_stop::RunTree,
    owned_tgid: u32,
) -> Option<crate::attach::member_stop::MemberStopHooks> {
    start_run_member_stops_with(engine, || {
        crate::attach::member_stop::MemberStopHooks::start(
            dir,
            tree,
            owned_tgid,
            &crate::attach::member_stop::WatchdogLauncher::SelfExe,
        )
    })
}

pub(super) fn start_run_member_stops_with(
    engine: &mut Engine,
    start: impl FnOnce() -> anyhow::Result<crate::attach::member_stop::MemberStopHooks>,
) -> Option<crate::attach::member_stop::MemberStopHooks> {
    if engine.module_only_active() {
        // Module-only starts no member-stop hooks: descendants are never
        // stopped, scanned or staged for learning. No unavailable gap
        // files — the mode, not a load failure, is the reason.
        return None;
    }
    match start() {
        Ok(hooks) => Some(hooks),
        Err(error) => {
            if capture_diagnostics_on() {
                emit_capture_diagnostic(&format!(
                    "p11scope: run member first-map stop unavailable: {error:#}"
                ));
            }
            engine.note_member_stop_unavailable();
            None
        }
    }
}

pub(super) fn run_owned_inner_with_host(
    args: &RunArgs,
    stop: Arc<SignalState>,
    host: &dyn Fn() -> crate::attach::MultiHostVerdict,
) -> Result<OwnedRunOutcome> {
    let policy = capture_policy(
        args.kind,
        args.metrics,
        args.unsafe_requested,
        args.counter_mode,
        args.track_short_lived,
        args.select_endpoint.as_deref(),
    )?;
    // 7.10b widening: an owned run accepts `--track-short-lived`; the
    // counter-mode combination already refused above in `capture_policy`.
    // DR-K8S-1: `run` controls its own child by PID, numbered in this
    // observer's namespace (whatever shape the capture scope takes);
    // refuse before anything is forked.
    crate::pidns::require_numbering_agrees(crate::pidns::numbering(), "run")?;
    warn_unsafe_policy(policy);
    let mut command = args.command.iter().cloned();
    let program = command
        .next()
        .ok_or_else(|| anyhow!("run: no command to exec"))?;
    // An exec failure is its own finite category (design §10.3). Resolving the
    // command first means a command that cannot run is refused by name before
    // anything is forked, attached, or released past its barrier. The
    // canonical path also labels the trace lines the identity proof cannot
    // resolve.
    let resolved_command = resolve_program(&program)
        .map_err(|error| anyhow!("run: exec {}: {error}", Path::new(&program).display()))?;
    let owned_command = resolved_command.to_string_lossy();
    // Name errors precede hazard errors: what cannot run is refused
    // by name before any kernel verdict is consulted, exactly as
    // `spawn` would refuse it at the fork.
    check_owned_target_runnable(&program, &args.command[1..], args.user.as_deref())
        .map_err(|error| anyhow!("run: starting the owned child: {error}"))?;
    let _host = host()?;
    // Before the fork: the owned child can install a seccomp filter after
    // attach, so no startup /proc reading can qualify it — only a kernel
    // proven to exempt the trampoline proceeds by default (F-01). An
    // initial unconfined status cannot qualify that future state.
    let return_admission = preflight_uretprobe_hazard(None, args.allow_confined_uretprobe)?;
    let uretprobe_override =
        return_admission
            .override_reason()
            .map(|reason| render::UretprobeOverride {
                flag: "--allow-uretprobe-on-confined-target",
                reason: reason.to_owned(),
            });
    // The slow startup (BPF loads, spawn, discovery, attach)
    // follows: one stderr line first so the run never looks hung.
    // After the fast name/host/hazard refusals above.
    emit_capture_diagnostic(&capture_starting_line());
    // The overlay-witness BPF session load is process setup, not query
    // work: run it before the child exists, never lazily inside a
    // pause-cycle engine apply it can outlast (see preload_session).
    crate::discovery::overlay_witness::preload_session();
    // Pre-spawn scope start for pre-arm windows (packet 6.13, R2-D1-5): the
    // unobserved outer bound cannot understate the spawn-to-attach gap.
    let scope_start_ns = crate::attach::monotonic_ns();
    // The run tree scope: a dedicated cgroup under the observer's own
    // cgroup; that is the root only when the observer itself runs in the
    // root cgroup, holding the owned child before release, so every
    // descendant is born in scope while ancestor limits and unit kill
    // semantics stay intact. Any failure below degrades to the exact
    // child with a named gap — never a refusal of a runnable command.
    let (pre_tree_group, mut run_tree_gap) = match crate::scope::RunCgroup::create_under_observer(
        std::path::Path::new("/sys/fs/cgroup"),
    ) {
        Ok(mut group) => {
            group.set_verbose(args.verbose);
            (Some(group), None)
        }
        Err(error) => {
            emit_capture_diagnostic(&format!(
                "p11scope: {}",
                run_tree_gap_reason("the run cgroup could not be created", &error)
            ));
            (None, Some(crate::render::RUN_TREE_DEGRADED.to_string()))
        }
    };
    let mut child = OwnedChild::spawn_verbose_as(
        program,
        command.collect(),
        args.verbose,
        args.user.as_deref(),
    )
    .map_err(|error| anyhow!("run: starting the owned child: {error}"))?;
    let pid = child.pid();
    // The barrier still holds the child: placement lands before its
    // first userspace instruction, and every failure still precedes
    // discovery, attach and the release. A group that fails after the
    // placement write is retired for cleanup-only (it may still hold
    // the child), never dropped while occupied.
    let (mut scope, mut run_cgroup, mut retired_cgroup) = match pre_tree_group {
        Some(group) => match group.place(pid) {
            Ok(()) => {
                let (scope, active, retired, gap) = run_tree_scope_or_exact(pid, group);
                run_tree_gap = gap;
                (scope, active, retired)
            }
            Err(error) => {
                emit_capture_diagnostic(&format!(
                    "p11scope: {}",
                    run_tree_gap_reason(
                        "the started command could not be placed in the run cgroup",
                        &error
                    )
                ));
                run_tree_gap = Some(crate::render::RUN_TREE_DEGRADED.to_string());
                // The write may have landed before the readback refused:
                // retire for cleanup-only so a possibly occupied dir is
                // removed after the reap, not leaked.
                (Scope::Pid(pid), None, Some(group))
            }
        },
        None => (Scope::Pid(pid), None, None),
    };
    let view = ProcessView::open(ProcessViewId(0), pid).map_err(|error| {
        combine_setup_failure(anyhow!("run: opening the owned child: {error}"), &mut child)
    })?;
    let capture_args = CaptureArgs {
        track_short_lived: args.track_short_lived,
        verbose: false,
        quiet: false,
        kind: args.kind,
        modules: args.modules.clone(),
        exclude_modules: args.exclude_modules.clone(),
        manifests: args.manifests.clone(),
        prearm_modules: args.prearm_modules.clone(),
        module_only: args.module_only.clone(),
        forwarding_modules: args.forwarding_modules.clone(),
        hooks: args.hooks.clone(),
        scope: ScopeArg::Pid(pid),
        metrics: args.metrics,
        counter_mode: args.counter_mode,
        select_endpoint: args.select_endpoint.clone(),
        duration: args.duration,
        out: args.out.clone(),
        output_owner: args.output_owner,
        out_is_stdout: args.out_is_stdout,
        max_events: args.max_events,
        max_scan_pids: args.max_scan_pids,
        ring_bytes: args.ring_bytes,
        drain_interval: args.drain_interval,
        unsafe_requested: args.unsafe_requested,
        allow_confined_uretprobe: args.allow_confined_uretprobe,
        attach_backend: args.attach_backend,
    };
    // Initial capture still uses the one `discover_plan` pass and keeps its
    // accepted state inside `Engine`; nothing below rescans or reopens.
    let resource_start = crate::timing::read_resource_sample();
    // A handoff failure seals its report from here, before any loop starts:
    // this stamp is the report's capture start, as the loop's own stamp is
    // on the terminal path.
    let wall_start = SystemTime::now();
    let cancel = stop.cancel_flag();
    let mut engine = Engine::discover_with_cancel(&capture_args, &scope, Some(view), &cancel)
        .map_err(|error| combine_setup_failure(error, &mut child))?;
    // On the run-tree scope discovery opens its own member views: the
    // held child must be among them, or the run would capture an empty
    // tree believing it is the command. The barrier still holds the
    // child, so an unretained child degrades to the exact child with
    // the finite gap — never a refusal of a runnable command. The
    // group is retired for cleanup-only (it still holds the placed
    // child); the re-discovery below observes only the started command.
    if run_tree_unretained_gap(&scope, engine.retains_pid(pid)).is_some() {
        let stale = anyhow!("the owned child has no live member view");
        emit_capture_diagnostic(&format!(
            "p11scope: {}",
            run_tree_gap_reason(
                "the started command was not retained in the run cgroup scope",
                &stale
            )
        ));
        retired_cgroup = run_cgroup.take();
        scope = Scope::Pid(pid);
        run_tree_gap = Some(crate::render::RUN_TREE_DEGRADED.to_string());
        let view = ProcessView::open(ProcessViewId(0), pid).map_err(|error| {
            combine_setup_failure(anyhow!("run: opening the owned child: {error}"), &mut child)
        })?;
        engine = Engine::discover_with_cancel(&capture_args, &scope, Some(view), &cancel)
            .map_err(|error| combine_setup_failure(error, &mut child))?;
    }
    if let Some(reason) = run_tree_gap {
        engine.note_run_tree_gap(&reason, None);
    }
    engine.set_scope_start_ns(scope_start_ns);
    engine.retain_return_probe_admission(return_admission);
    // The stop flag arrives from `run_owned`, which keeps its own clone so a
    // signalled `always` failure can be named an interruption, not a refusal.
    // Before the attach, and before the child crosses its barrier: a bad `-o`
    // path must never cost a released child or a loaded session.
    let mut out = OutputSink::open(args.kind, args.out.as_deref(), args.out_is_stdout)
        .map_err(|error| combine_setup_failure(error, &mut child))?;

    // 7.10b: arm extensive mode before the session publishes its
    // CONFIG bit. Counter policies never arm (the CLI combination
    // already refused). An owned `run` passes its direct child as the
    // explicit owned target, which arms the PID target-exec consumer
    // for the child even under the run-tree cgroup scope; it never
    // arms the gap consumer.
    let (extensive, owned) = owned_extensive_arm(args.track_short_lived, policy, pid);
    engine.arm_extensive(extensive, policy, owned);
    // `start_owned_session` arms the pre-exec loader context before the
    // barrier when exact PT_INTERP binding is safe, and otherwise leaves
    // `initial_set_capture = none` with sticky `PARTIAL`.
    let mut session = engine
        .start_owned_session(policy, &mut child, args.ring_bytes, args.attach_backend)
        .map_err(attach_session_context)
        .map_err(|error| combine_setup_failure(error, &mut child))?;
    // Owned keeps CAP_SYS_ADMIN when held and never sheds it; a setcap
    // run needs none (bisected to be50cad25; controller ruling 2026-11-08, F1).
    session
        .drop_post_setup_capabilities(true)
        .map_err(|error| anyhow::anyhow!("post-setup capability drop: {error}"))
        .map_err(|error| combine_setup_failure(error, &mut child))?;

    let preflight = {
        let marker = marker_never_seen();
        let cancelled = cancelled_by(&stop);
        let mut io = SessionPauseIo::new(&mut engine, &mut session, &child, &marker, &cancelled);
        PauseCoordinator::preflight(args.pause, &child, &mut io).map_err(pause_failure)
    };
    let coordinator = match settle_pause_preflight(
        args.pause,
        preflight,
        child.pid(),
        child.generation().get(),
    ) {
        Ok(coordinator) => coordinator,
        Err(error) => {
            return Err(combine_preflight_failure_with(
                error,
                || {
                    session.detach_producers_driven(
                        || stop.second_sigint_seen(),
                        terminal_diagnostics().as_mut(),
                    )
                },
                || {
                    child
                        .terminate_and_reap()
                        .map(|_| ())
                        .map_err(|error| anyhow!("run: settling the original child: {error}"))
                },
            ));
        }
    };
    let mut owned = Owned {
        child: Some(child),
        pending_handoff: None,
        coordinator,
        policy: args.pause,
        kill_on_timeout: args.kill_on_timeout,
        pid,
        exit_code: None,
        requested_kill: false,
        still_running: false,
        settlement_unknown: false,
        handoff_note: None,
        error_handoff: false,
        prearm_scope_start_ns: scope_start_ns,
        prearm_release_ns: None,
        run_cgroup,
        run_cgroup_retired: retired_cgroup,
        member_stops: None,
    };

    // Arm before the barrier: the owned window has to be protected from the
    // child's first loader event, not from the first tick after it. Owned is
    // already constructed so an arm failure uses coordinator-first cleanup.
    {
        let marker = marker_never_seen();
        let cancelled = cancelled_by(&stop);
        let child = owned
            .child
            .as_ref()
            .expect("owned child is present before arm");
        let mut io = SessionPauseIo::new(&mut engine, &mut session, child, &marker, &cancelled);
        if let Err(error) = owned.coordinator.arm(&mut io) {
            // Never-stop: an Always arm failure that is not lifecycle
            // collects unpaused with a pause_unavailable gap instead of
            // aborting before the capture. Lifecycle still aborts.
            if error.lifecycle() {
                return Err(finish_owned_handoff_error(
                    pause_failure(error),
                    HANDOFF_STEP_PAUSE_ARM,
                    &mut engine,
                    &mut session,
                    &mut owned,
                    &stop,
                    &mut out,
                    args.kind,
                    policy,
                    &scope,
                    args.ring_bytes,
                    resolve_drain_cadence(args.kind, args.drain_interval),
                    args.max_events,
                    uretprobe_override.clone(),
                    Some(&owned_command),
                    resource_start,
                    wall_start,
                ));
            }
            let always = error.required();
            retire_pause_policy(error).map_err(|error| {
                finish_owned_handoff_error(
                    error,
                    HANDOFF_STEP_PAUSE_ARM,
                    &mut engine,
                    &mut session,
                    &mut owned,
                    &stop,
                    &mut out,
                    args.kind,
                    policy,
                    &scope,
                    args.ring_bytes,
                    resolve_drain_cadence(args.kind, args.drain_interval),
                    args.max_events,
                    uretprobe_override.clone(),
                    Some(&owned_command),
                    resource_start,
                    wall_start,
                )
            })?;
            if always {
                owned.coordinator.note_unavailable();
            }
        }
    }

    // The pause chain stops only the owned child; its descendants stop
    // at their first map of each uncleared executable file instead, so
    // a short-lived member's provider attaches before its first call.
    // Started before the barrier release, so no member predates it. A
    // load refusal keeps the run (learning still covers later mappers).
    // Independent of the pause policy: `--pause never` leaves the owned
    // child unpaused, but descendants still stop at first map — without
    // this a never-pause tree reaches its provider calls before the
    // probes attach.
    if let Some(group) = owned.run_cgroup.as_ref()
        && let Scope::Cgroup { dir, .. } = &scope
    {
        let tree = crate::attach::member_stop::RunTree::of(group);
        owned.member_stops = start_run_member_stops(&mut engine, dir, tree, pid);
    }

    let release = owned
        .child
        .as_mut()
        .expect("owned child is present before release")
        .release_until(Instant::now() + EXEC_HANDOFF_TIMEOUT, || {
            stop.first_signal()
        })
        .map_err(|failure| anyhow!("run: {failure}"));
    if let Err(error) = release {
        return Err(finish_owned_handoff_error(
            error,
            HANDOFF_STEP_EXEC,
            &mut engine,
            &mut session,
            &mut owned,
            &stop,
            &mut out,
            args.kind,
            policy,
            &scope,
            args.ring_bytes,
            resolve_drain_cadence(args.kind, args.drain_interval),
            args.max_events,
            uretprobe_override.clone(),
            Some(&owned_command),
            resource_start,
            wall_start,
        ));
    }
    owned.prearm_release_ns = owned.child.as_ref().and_then(|child| child.release_ns());
    {
        let marker = marker_never_seen();
        let cancelled = cancelled_by(&stop);
        let child = owned
            .child
            .as_ref()
            .expect("owned child is present after release");
        let mut io = SessionPauseIo::new(&mut engine, &mut session, child, &marker, &cancelled);
        let revalidated = post_release_pass(&mut owned.coordinator, &mut io);
        if let Err(error) = revalidated {
            return Err(finish_owned_handoff_error(
                error,
                HANDOFF_STEP_POST_RELEASE,
                &mut engine,
                &mut session,
                &mut owned,
                &stop,
                &mut out,
                args.kind,
                policy,
                &scope,
                args.ring_bytes,
                resolve_drain_cadence(args.kind, args.drain_interval),
                args.max_events,
                uretprobe_override.clone(),
                Some(&owned_command),
                resource_start,
                wall_start,
            ));
        }
    }

    let evidence = run_loop(
        &mut engine,
        &mut session,
        &scope,
        args.kind,
        policy,
        args.duration,
        args.max_events,
        out,
        &stop,
        Some(&mut owned),
        args.drain_interval,
        args.ring_bytes,
        uretprobe_override,
        resource_start,
        args.select_endpoint.as_deref(),
        Some(&owned_command),
    )
    .map_err(|error| combine_handoff_failure(error, abort_pending_and_name(&mut owned)))?;
    if let Err(error) = commit_staged_duration_handoff(
        &mut owned.pending_handoff,
        &mut owned.handoff_note,
        &mut owned.exit_code,
        &mut owned.still_running,
    ) {
        return Err(combine_handoff_failure(
            error,
            abort_pending_and_name(&mut owned),
        ));
    }
    // A signalled death is reported as one. `run` owns this child, so its
    // status is available and folding a SIGSYS into a bare exit code would be
    // the tool hiding a kill it may itself have caused (uretprobe_hazard §1).
    if let Some(code) = owned.exit_code
        && let Some(explanation) =
            uretprobe_hazard::describe_owned_child_death(code, evidence.attached_probes)
    {
        emit_capture_diagnostic(&format!("p11scope: {explanation}"));
    }
    // A handed-back child is named on the terminal path (SYSPLAN residual
    // F-15): the evidence already carries `handoff_child_pid`, and the
    // operator reading stderr gets the same PID plus the handoff state.
    // The note is the one the settlement stored when it committed the
    // handoff, so an event-budget handoff never prints the duration text.
    // Still exit 0 — a deliberate handoff is observer success.
    emit_stored_handoff_note(&mut owned);
    // A nonzero child status is named on stderr: the observer exits
    // with it, and that exit must never be silent about whose status
    // it is. A clean exit needs no line; a handed-back child has none.
    if let Some(line) = child_exit_status_line(owned.exit_code) {
        emit_capture_diagnostic(&line);
    }
    Ok(OwnedRunOutcome {
        child_exit_code: owned.exit_code,
        requested_timeout_kill: owned.requested_kill,
        child_still_running: owned.still_running,
        child_pid: owned.pid,
        error_handoff: owned.error_handoff,
        evidence,
    })
}

/// Refuses before a single probe is installed when this kernel would kill the
/// target for carrying a uretprobe, and warns instead when the operator has
/// accepted that.
///
/// `target` is the one pid a `--pid` capture probes; `None` means the scope
/// attaches process-wide, so the processes that would run the trampoline
/// cannot be enumerated — or, for `run`, that the owned child arms any
/// filter after exec, which is after attach, so there is nothing to read
/// yet and only a proven-clean kernel proceeds. The death report stays as
/// the second layer for override runs.
pub(super) fn preflight_uretprobe_hazard(
    target: Option<u32>,
    overridden: bool,
) -> Result<uretprobe_hazard::ReturnProbeAdmission> {
    let admission =
        uretprobe_hazard::admit(target, overridden).map_err(uretprobe_hazard::refusal_error)?;
    if let Some(reason) = admission.override_reason() {
        emit_capture_diagnostic(&format!(
            "p11scope: WARNING: {reason}. Continuing because \
             --allow-uretprobe-on-confined-target was given"
        ));
    }
    Ok(admission)
}

/// DR-K8S-1: a PID scope is refused unless `/proc` PIDs are proven to be the
/// kernel's (`pid-namespace-mismatch`), before anything is discovered or
/// attached; any other scope proceeds, with the stderr warning that its
/// evidence (`pid_namespace`, an observation gap) backs.
pub(super) fn pid_namespace_preflight(
    scope: &ScopeArg,
    numbering: &crate::pidns::PidNumbering,
) -> Result<Option<String>> {
    let what = match scope {
        ScopeArg::Pid(pid) => format!("--pid {pid}"),
        ScopeArg::Cgroup(_) => "a --cgroup capture".to_string(),
        ScopeArg::System => "a --system capture".to_string(),
    };
    // DR-RETRO-PIDNS-2: a /proc with no entry for this observer refuses
    // every scope by name, before the self-probe could fail misleadingly.
    crate::pidns::require_self_served(numbering, &what)?;
    if let ScopeArg::Pid(_) = scope {
        crate::pidns::require_numbering_agrees(numbering, &what)?;
    }
    Ok(crate::pidns::nested_warning(numbering))
}

/// Zero modules is not an error; point the operator at the discovery diagnostics.
pub(super) fn no_modules_hint(scope: &ScopeArg) -> String {
    match scope {
        ScopeArg::Pid(pid) => format!(
            "p11scope: no PKCS#11 modules discovered in pid {pid}; run \
             `p11scope inspect --pid {pid}` or `p11scope doctor --pid {pid}` to see why"
        ),
        ScopeArg::Cgroup(path) => format!(
            "p11scope: no PKCS#11 modules discovered in cgroup {0}; run \
             `p11scope inspect --pid <n>` for a process in it or \
             `p11scope doctor --cgroup {0}` to see why",
            path.display()
        ),
        ScopeArg::System => "p11scope: no PKCS#11 modules discovered system-wide; run \
             `p11scope inspect --system` for the whole-machine catalog, \
             `p11scope inspect --pid <n>` for one process, or `p11scope doctor` to see why"
            .to_string(),
    }
}

/// stderr lines for capture startup, in emit order: the empty-plan line
/// (built by the caller) when nothing attached, then one line per distinct replaced file whenever
/// the plan's skips carry the replaced-file reason — even when other modules
/// did attach. Empty when a named pid died (its missing-process line speaks
/// instead) or when no replaced file was skipped.
pub(super) fn capture_start_hint_lines(
    empty_hint: Option<String>,
    named_pid_gone: bool,
    skipped: &[crate::discovery::scan::Skipped],
) -> Vec<String> {
    if named_pid_gone {
        return Vec::new();
    }
    let mut lines = Vec::new();
    lines.extend(empty_hint);
    lines.extend(replaced_file_hint_lines(skipped));
    lines
}

/// stderr lines naming the distinct replaced provider files behind this
/// capture's discovery gaps, so a profile/trace report still names
/// the file instead of only pointing at inspect/doctor. One line per
/// distinct file, the first eight in sorted order with any rest counted;
/// every subject is control-escaped for the terminal. Empty when no plan
/// skip carries the replaced-file reason.
pub(super) fn replaced_file_hint_lines(skipped: &[crate::discovery::scan::Skipped]) -> Vec<String> {
    const SHOWN: usize = 8;
    let mut files: Vec<&str> = skipped
        .iter()
        .filter(|skip| skip.reason == crate::discovery::scan::REPLACED_PROVIDER_REASON)
        .map(|skip| skip.subject.as_str())
        .collect();
    files.sort_unstable();
    files.dedup();
    let mut lines: Vec<String> = files
        .iter()
        .take(SHOWN)
        .map(|file| {
            format!(
                "p11scope: {}: {}; restart the process to count its calls",
                render::escape_controls(file),
                crate::discovery::scan::REPLACED_PROVIDER_REASON
            )
        })
        .collect();
    if files.len() > SHOWN {
        lines.push(format!(
            "p11scope: ... and {} more replaced files not shown",
            files.len() - SHOWN
        ));
    }
    lines
}

/// DR-K8S-5 `--cgroup` proof: whether this empty capture proved every
/// cgroup member visible and readable from the observer's namespace.
/// Only `--cgroup` can prove it: its membership is the held cgroup's
/// `cgroup.procs` listing, where an invisible member reads as `0`
/// (a loud loss, never a silent pid) and every listed member is
/// either scanned into a view, provably gone, or a loud skip — so a
/// clean plan with an available scan is proof, not absence of data.
/// Any member unproven, unreadable or invisible fails this, as does
/// every non-cgroup scope.
pub(super) fn cgroup_empty_proof(scope: &ScopeArg, engine: &Engine) -> bool {
    if !matches!(scope, ScopeArg::Cgroup(_)) {
        return false;
    }
    if !engine.plan().modules.is_empty() {
        return false;
    }
    if engine.scan_unavailable_now().is_some() {
        return false;
    }
    empty_plan_is_clean(engine.plan())
}

/// DR-K8S-5 naming: the engine state that left this empty plan
/// unproven — the scan-unavailable reason first (it poisons every gap
/// below it), else the highest-priority classified plan gap (confirmed
/// provider, unexamined file, discovery stop, in that order). `None`
/// when the plan is clean: a scope the proof never covers refuses
/// unnamed, exactly as before.
pub(super) fn nested_empty_gap<'a>(
    scan_unavailable: Option<&'a str>,
    plan: &'a crate::plan::AttachPlan,
) -> Option<crate::pidns::NestedEmptyGap<'a>> {
    if let Some(reason) = scan_unavailable {
        return Some(crate::pidns::NestedEmptyGap::ScanUnavailable(reason));
    }
    let classes = classify_empty_plan(plan);
    classes
        .confirmed
        .iter()
        .chain(classes.unexamined.iter())
        .chain(classes.discovery_stops.iter())
        .next()
        .map(|skip| crate::pidns::NestedEmptyGap::PlanGap {
            subject: skip.subject.as_str(),
            reason: skip.reason.as_str(),
        })
}

/// DR-K8S-5 refusal with the `--system` and `--cgroup` carve-outs:
/// an idle node at capture start is normal (pods arrive later), so a
/// nested observer's `--system` capture always proceeds as an
/// ordinary empty capture — PARTIAL with the `pid_namespace`
/// observation cause — and the forced sweeps attach providers that
/// appear mid-run. A `--cgroup` capture that proved every member
/// visible and readable proceeds the same way. What still refuses is
/// emptiness that cannot be told apart from invisibility: a `--pid`
/// capture (already refused at preflight; kept here as defense in
/// depth) and a `--cgroup` capture with an unproven member.
pub(super) fn refuse_nested_empty_capture_for_scope(
    numbering: &crate::pidns::PidNumbering,
    scope: &ScopeArg,
    what: &str,
    engine: &Engine,
) -> Result<()> {
    if matches!(scope, ScopeArg::System) {
        return Ok(());
    }
    if cgroup_empty_proof(scope, engine) {
        return Ok(());
    }
    let gap = nested_empty_gap(engine.scan_unavailable_now(), engine.plan());
    crate::pidns::refuse_nested_empty_capture(
        numbering,
        what,
        engine.plan().modules.is_empty(),
        gap,
    )
}

/// The carved-out empty line: the existing nothing-found sentence
/// plus the proof (data-always): how many members were scanned.
pub(super) fn proven_cgroup_empty_hint(path: &Path, scanned: usize) -> String {
    let members = if scanned == 1 {
        "1 process scanned".to_string()
    } else {
        format!("{scanned} processes scanned")
    };
    format!(
        "p11scope: no PKCS#11 modules discovered in cgroup {0} ({members}); run \
         `p11scope inspect --pid <n>` for a process in it or \
         `p11scope doctor --cgroup {0}` to see why",
        path.display()
    )
}

/// The zero-probes summary; `first` is the first per-slot failure message and
/// carries the same target-controlled path bytes.
pub(super) fn format_total_attach_refusal(failed: usize, attempted: usize, first: &str) -> String {
    format!(
        "p11scope: {failed}/{attempted} attach attempts failed, every one the same way - this \
         almost always means the environment cannot attach BPF uprobes at all: missing \
         CAP_BPF/CAP_SYS_ADMIN (or root), a kernel lockdown mode, or a restrictive \
         kernel.perf_event_paranoid sysctl. First underlying error: {}",
        render::escape_controls(first)
    )
}

pub(super) fn warn_unsafe_policy(policy: CapturePolicy) {
    if policy.uses_unsafe_decoders() {
        emit_capture_diagnostic(
            "p11scope: WARNING: unsafe-unvalidated-metadata follows caller-supplied pointer \
             topology and is only for trusted, ABI-valid workloads",
        );
    }
}
