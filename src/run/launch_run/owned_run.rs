//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/launch_run.rs

use super::*;

pub(in crate::run) fn run_owned_inner_with_host(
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
    let view = ProcessView::open(ProcessViewId::ALONE, pid).map_err(|error| {
        combine_setup_failure(anyhow!("run: opening the owned child: {error}"), &mut child)
    })?;
    let capture_args = CaptureArgs {
        track_short_lived: args.track_short_lived,
        verbose: false,
        quiet: false,
        count_internal_calls: args.count_internal_calls,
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
    let wall_start = crate::clock::system_now();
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
        let view = ProcessView::open(ProcessViewId::ALONE, pid).map_err(|error| {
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
                    args.count_internal_calls,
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
                    args.count_internal_calls,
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
        .release_until_recorded(
            crate::clock::now() + EXEC_HANDOFF_TIMEOUT,
            || stop.first_signal(),
            || session.owned_exec_recorded(engine.discovery_held_len()),
        )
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
            args.count_internal_calls,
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
                args.count_internal_calls,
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
        args.count_internal_calls,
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
