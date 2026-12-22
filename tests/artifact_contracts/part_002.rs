
#[test]
fn owner_retry_boundaries_are_the_only_owner_exports_requested_by_the_build() {
    // Ordinary flavors keep these two literal owner exports. The private
    // journal mode retains its reason-aware removal through a separate gate;
    // native_journal_link checks the actual ordinary/private ELF separation.
    let source = std::fs::read_to_string("build.rs").expect("read build script");
    for helper in ["p11_owner_lease", "p11_owner_refund"] {
        let export = format!("link-arg=--export={helper}");
        assert_eq!(
            source.matches(&export).count(),
            1,
            "missing exact ordinary {helper} export"
        );
    }
    assert_eq!(
        source.matches("link-arg=--export=p11_owner_").count(),
        2,
        "ordinary owner exports must not add a pointer-taking transaction"
    );
}
#[test]
fn ia32_argument_reader_is_the_exact_scalar_reader_export_requested_by_the_build() {
    let source = std::fs::read_to_string("build.rs").expect("read build script");
    assert_eq!(
        source
            .matches("link-arg=--export=p11_read_ia32_arg")
            .count(),
        1,
        "the ia32 scalar reader must be retained as one exported BPF global"
    );
    assert_eq!(
        source.matches("link-arg=--export=p11_read_").count(),
        1,
        "no other pointer or reader boundary may cross the global ABI"
    );
}
static NATIVE_SUITE_GATE: Mutex<()> = Mutex::new(());

/// Default for `P11SCOPE_TEST_TIME_SCALE`, matching the Python harnesses.
const DEFAULT_TEST_TIME_SCALE: f64 = 5.0;

/// A SLACK hang-guard bound for `timeout(1)`: `seconds` scaled by
/// `P11SCOPE_TEST_TIME_SCALE`. Use it only where expiry can mean nothing but
/// failure, so a passing run never waits it out and only a loaded host
/// approaches it. SEMANTIC bounds (a deadline a case asserts) and
/// forced-cleanup grace periods stay literal.
fn slack_timeout(seconds: u64) -> String {
    format!("{}s", slack_duration(seconds).as_secs())
}
/// The same SLACK scaling as [`slack_timeout`], as a whole-second
/// [`std::time::Duration`] for in-process waits.
fn slack_duration(seconds: u64) -> std::time::Duration {
    let scale = match std::env::var("P11SCOPE_TEST_TIME_SCALE") {
        Ok(raw) if !raw.trim().is_empty() => raw.trim().parse::<f64>().unwrap_or(f64::NAN),
        _ => DEFAULT_TEST_TIME_SCALE,
    };
    assert!(
        scale.is_finite() && scale >= 1.0,
        "P11SCOPE_TEST_TIME_SCALE must be a finite number >= 1"
    );
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let scaled = (seconds as f64 * scale).ceil() as u64;
    std::time::Duration::from_secs(scaled)
}
/// SLACK hang guard for one runner subprocess (a whole native Python suite
/// or a helper script): its expiry can only mean a hang.
const RUNNER_DEADLINE_SECONDS: u64 = 120;

/// A runner child that leads its own process group. While the leader is
/// unreaped it pins the group id, so `kill(-pgid, SIGKILL)` reaches only
/// its own tree; dropping an unreaped guard (a panic or an expired
/// deadline) ends the whole group, stopped members included, then reaps.
struct GroupChild {
    child: std::process::Child,
    reaped: bool,
}
impl Drop for GroupChild {
    fn drop(&mut self) {
        if !self.reaped {
            // SAFETY: process_group(0) made this unreaped child its group's
            // leader, so the group id cannot have been reused.
            unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
            let _ = self.child.wait();
        }
    }
}
/// Live (non-zombie) members of process group `pgid` other than `leader`.
fn group_survivors(pgid: u32, leader: u32) -> Vec<String> {
    let mut survivors = Vec::new();
    for entry in fs::read_dir("/proc").expect("/proc is readable").flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == leader {
            continue;
        }
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some((head, tail)) = stat.rsplit_once(") ") else {
            continue;
        };
        let fields: Vec<&str> = tail.split_whitespace().collect();
        if fields.len() > 2 && fields[2] == pgid.to_string() && !matches!(fields[0], "Z" | "X") {
            let comm = head.split_once(" (").map_or("", |(_, comm)| comm);
            survivors.push(format!("pid {pid} state {} ({comm})", fields[0]));
        }
    }
    survivors
}
/// Run `program args` as its own process-group leader, with a null stdin
/// (as `Command::output` gives) and a scaled deadline. On every exit path
/// the whole group is SIGKILLed before the leader is reaped, so no
/// descendant, stopped or not, outlives the test; members still alive once
/// the leader has exited are a leak and fail the run.
fn run_group(program: &str, args: &[&str]) -> std::process::Output {
    run_group_within(program, args, slack_duration(RUNNER_DEADLINE_SECONDS))
}
/// [`run_group`] with an explicit deadline.
fn run_group_within(
    program: &str,
    args: &[&str],
    limit: std::time::Duration,
) -> std::process::Output {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;

    let directory = tempfile::tempdir().expect("runner output directory");
    let stdout_path = directory.path().join("stdout");
    let stderr_path = directory.path().join("stderr");
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout_path).expect("runner stdout file"))
        .stderr(fs::File::create(&stderr_path).expect("runner stderr file"))
        .process_group(0)
        .die_with_parent()
        .spawn()
        .unwrap_or_else(|error| panic!("running {program}: {error}"));
    let pid = child.id();
    let mut owned = GroupChild {
        child,
        reaped: false,
    };
    let deadline = std::time::Instant::now() + limit;
    let expired = loop {
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: valid output for our own unreaped child; WNOWAIT keeps it
        // unreaped so the group id stays pinned for the group kill below.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::Interrupted,
                "waiting for {program}: {error}"
            );
        } else {
            // SAFETY: zero-initialized output, filled by successful waitid.
            if unsafe { info.assume_init().si_pid() } == pid as i32 {
                break false;
            }
        }
        if std::time::Instant::now() >= deadline {
            break true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let mut survivors = Vec::new();
    if !expired {
        // A member that is merely finishing gets a short grace to exit.
        let grace = std::time::Instant::now() + slack_duration(1);
        loop {
            survivors = group_survivors(pid, pid);
            if survivors.is_empty() || std::time::Instant::now() >= grace {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    // SAFETY: the leader is still unreaped, so the group id is still ours.
    unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
    let status = owned.child.wait().expect("reap runner leader");
    owned.reaped = true;
    let stdout = fs::read(&stdout_path).expect("read runner stdout");
    let stderr = fs::read(&stderr_path).expect("read runner stderr");
    assert!(
        !expired,
        "{program} {args:?} exceeded its {}s deadline\nstdout:\n{}\nstderr:\n{}",
        limit.as_secs(),
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    assert!(
        survivors.is_empty(),
        "{program} {args:?} left live process-group members (now killed): {survivors:?}"
    );
    std::process::Output {
        status,
        stdout,
        stderr,
    }
}
fn read(path: &str) -> String {
    split_sources::load_joined(std::path::Path::new("."), path)
        .unwrap_or_else(|error| panic!("reading {path}: {error}"))
}
fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source
        .split_once(start)
        .unwrap_or_else(|| panic!("missing section start: {start}"))
        .1
        .split_once(end)
        .unwrap_or_else(|| panic!("missing section end: {end}"))
        .0
}
fn contract_section<'a>(source: &'a str, start: &str, end: &str) -> Result<&'a str, String> {
    source
        .split_once(start)
        .ok_or_else(|| format!("missing contract section start: {start}"))?
        .1
        .split_once(end)
        .map(|(section, _)| section)
        .ok_or_else(|| format!("missing contract section end: {end}"))
}
fn require_contract_marker(section: &str, marker: &str, contract: &str) -> Result<(), String> {
    if section.contains(marker) {
        Ok(())
    } else {
        Err(format!("{contract} missing {marker:?}"))
    }
}
fn require_before(source: &str, first: &str, second: &str, contract: &str) -> Result<(), String> {
    let first = source
        .find(first)
        .ok_or_else(|| format!("{contract} missing first marker {first:?}"))?;
    let second = source
        .find(second)
        .ok_or_else(|| format!("{contract} missing second marker {second:?}"))?;
    if first < second {
        Ok(())
    } else {
        Err(format!("{contract} is out of order"))
    }
}

// Item-bounded check adapters: each takes parser-located item bodies
// (and declaration-order indexes for cross-item order) instead of
// concatenated sections. Implemented with the guard rework; the
// killing fixtures below fail until then.
fn check_pause_route(
    selected_body: &str,
    backend_body: &str,
    selected_idx: usize,
    backend_idx: usize,
) -> Result<(), String> {
    require_contract_marker(
        selected_body,
        "let pause_key = pause_key_for(",
        "owned capability validation",
    )?;
    require_contract_marker(backend_body, "Self::start_inner(", "session load")?;
    if selected_idx < backend_idx {
        Ok(())
    } else {
        Err("owned capability validation before load".into())
    }
}
fn check_preparation_order(body: &str) -> Result<(), String> {
    let ordered_steps = [
        "ValidatePolicy,",
        "ValidateRuntime,",
        "ValidatePrograms,",
        "PublishScope,",
        "PrepareIdentity,",
        "PublishDescriptors,",
        "PublishAsync,",
        "PublishShapes,",
        "PublishAttributes,",
        "FreezePublished,",
        "SelectScope,",
        "operation(LoadProgram(name))?;",
        "operation(FreezeDeferred(name))?;",
        "operation(PublishTailCalls)?;",
        "operation(PrepareEventsDomain)?;",
    ];
    for pair in ordered_steps.windows(2) {
        require_before(body, pair[0], pair[1], "session preparation sequence")?;
    }
    Ok(())
}
fn check_scheduling_absence(body: &str) -> Result<(), String> {
    if body.contains("attach(\"interface_list_worker\",") {
        return Err("interface-list worker must be loaded but never attached".into());
    }
    Ok(())
}

fn check_preparation_arms(body: &str) -> Result<(), String> {
    for (step, next, operation) in [
        (
            "SessionPreparation::ValidatePolicy",
            "SessionPreparation::ValidateRuntime",
            "validate_policy_maps(&ebpf",
        ),
        (
            "SessionPreparation::ValidateRuntime",
            "SessionPreparation::ValidatePrograms",
            "validate_runtime_maps(&ebpf",
        ),
        (
            "SessionPreparation::ValidatePrograms",
            "SessionPreparation::PublishScope",
            "validate_program_inventory(&ebpf",
        ),
        (
            "SessionPreparation::PublishScope",
            "SessionPreparation::PrepareIdentity",
            "crate::scope::publish(",
        ),
        (
            "SessionPreparation::PrepareIdentity",
            "SessionPreparation::PublishDescriptors",
            "prepare_identity(&mut ebpf",
        ),
        (
            "SessionPreparation::PublishDescriptors",
            "SessionPreparation::PublishAsync",
            "publish_descriptors(",
        ),
        (
            "SessionPreparation::PublishAsync",
            "SessionPreparation::PublishShapes",
            "publish_async_catalog(&mut ebpf)",
        ),
        (
            "SessionPreparation::PublishShapes",
            "SessionPreparation::PublishAttributes",
            "crate::shapes::publish(&mut ebpf",
        ),
        (
            "SessionPreparation::PublishAttributes",
            "SessionPreparation::FreezePublished",
            "publish_attribute_catalog(&mut ebpf",
        ),
        (
            "SessionPreparation::FreezePublished",
            "SessionPreparation::SelectScope",
            "freeze_published_maps(&ebpf)",
        ),
        (
            "SessionPreparation::SelectScope",
            "SessionPreparation::LoadProgram",
            "uprobe_scope = if let Some(pin) = selected",
        ),
        (
            "SessionPreparation::LoadProgram(prog_name)",
            "SessionPreparation::FreezeDeferred(name)",
            "prog.load()",
        ),
        (
            "SessionPreparation::FreezeDeferred(name)",
            "SessionPreparation::PublishTailCalls",
            "freeze_map(name",
        ),
        (
            "SessionPreparation::PublishTailCalls",
            "SessionPreparation::PrepareEventsDomain",
            "publish_and_freeze_tail_calls(&mut ebpf",
        ),
        (
            "SessionPreparation::PrepareEventsDomain",
            "                }\n                Ok(())",
            "events::EventsDomain::from_events(&ebpf)",
        ),
    ] {
        let arm = contract_section(body, step, next)?;
        require_contract_marker(arm, operation, "session preparation operation")?;
    }
    // The PrepareIdentity arm derives the gate from the object (counter
    // sessions load the gate-free counter object even in gate-1 builds);
    // a build-wide LOADER_GATE_BUILD here refused every counter mode.
    let prepare_identity = contract_section(
        body,
        "SessionPreparation::PrepareIdentity",
        "SessionPreparation::PublishDescriptors",
    )?;
    require_contract_marker(
        prepare_identity,
        "identity_gate_required(counter.is_some())",
        "per-object gate requirement",
    )?;
    // A closed selected session pins the probe scope to its owned process;
    // without a selection the scope match below stays the fallback.
    let select_scope = contract_section(
        body,
        "SessionPreparation::SelectScope",
        "SessionPreparation::LoadProgram",
    )?;
    for (marker, contract) in [
        ("NonZeroU32::new(pin.pid())", "selected-process scope pin"),
        ("match scope", "unselected scope fallback"),
        (
            "Scope::Pid(pid) => UProbeScope::OneProcess",
            "pid scope fallback",
        ),
        (
            "Scope::Cgroup { .. } | Scope::System => UProbeScope::AllProcesses",
            "cgroup/system scope fallback",
        ),
    ] {
        require_contract_marker(select_scope, marker, contract)?;
    }
    Ok(())
}

fn check_dynamic_attachment(sites: &[&str]) -> Result<(), String> {
    for attach_site in sites {
        if attach_site.contains("interface_list_worker") && attach_site.contains(".attach") {
            return Err("interface-list worker must never be attached".into());
        }
    }
    Ok(())
}

fn check_tail_helpers(tail: &str, pair: &str, publication: &str) -> Result<(), String> {
    for marker in [
        "if actual_worker != Some(worker_id)",
        "if actual_retired.is_some()",
    ] {
        require_contract_marker(tail, marker, "TAIL_CALLS exact readback")?;
    }
    for pair in [
        (
            "write(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;",
            "read(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;",
        ),
        (
            "read(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;",
            "read(state, TAIL_CALLS_TEMPLATE_SECOND_SLOT)?;",
        ),
        (
            "read(state, TAIL_CALLS_TEMPLATE_SECOND_SLOT)?;",
            "freeze(state)",
        ),
    ] {
        require_before(tail, pair.0, pair.1, "TAIL_CALLS helper sequence")?;
    }
    require_contract_marker(
        pair,
        "if actual_second != Some(second_id)",
        "PAIR_CALLS exact readback",
    )?;
    for step in [
        (
            "write(state, PAIR_CALLS_SECOND_SLOT)?;",
            "read(state, PAIR_CALLS_SECOND_SLOT)?;",
        ),
        ("read(state, PAIR_CALLS_SECOND_SLOT)?;", "freeze(state)"),
    ] {
        require_before(pair, step.0, step.1, "PAIR_CALLS helper sequence")?;
    }
    for marker in [
        ".program(\"interface_list_worker\")",
        ".program(\"p11_entry_template_second\")",
        "tails.set(slot, &worker_fd, 0)?;",
        "pairs.set(slot, &second_fd, 0)?;",
        "program_array_id(TAIL_POLICY_MAP, map, slot)",
        "program_array_id(PAIR_POLICY_MAP, map, slot)",
        "require_empty_pair_calls(map)?;",
        "freeze_map(TAIL_POLICY_MAP, map)",
        "freeze_map(PAIR_POLICY_MAP, map)",
    ] {
        require_contract_marker(publication, marker, "tail-call publication")?;
    }
    // The default and Inventory objects have no PAIR_CALLS: only the unsafe
    // object publishes the pair continuation, after the worker array.
    require_before(
        publication,
        "publish_tail_calls_with(",
        "if !enabled {",
        "worker array before the pair gate",
    )?;
    require_before(
        publication,
        "if !enabled {",
        "publish_pair_calls_with(",
        "pair array only for the unsafe object",
    )
}

#[allow(clippy::too_many_arguments)]
fn check_policy_maps(
    base: &str,
    feature: &str,
    freeze: &str,
    defers: &str,
    read_meta: &str,
    compare_meta: &str,
    policy_maps: &str,
    prepare_inner: &str,
) -> Result<(), String> {
    let compact: String = base
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>()
        .replace(",)", ")");
    for expected in [
        "(\"CONFIG\",map_metadata(MapType::Array,4,8,2,BPF_F_RDONLY_PROG))",
        "(\"PID_FILTER\",map_metadata(MapType::Hash,4,8,1_024,BPF_F_RDONLY_PROG))",
        "(\"CGROUP_FILTER\",map_metadata(MapType::CgroupArray,4,4,1,0))",
        "(\"DESCRIPTORS\",map_metadata(MapType::Array,4,18,MAX_DESCRIPTORS,BPF_F_RDONLY_PROG))",
        "(\"ASYNC_FUNCTIONS\",map_metadata(MapType::Hash,32,4,128,BPF_F_RDONLY_PROG))",
        "(\"MECH_SHAPE\",map_metadata(MapType::Hash,8,4,p11scope_ebpf_common::MAX_MECH_SHAPES,BPF_F_RDONLY_PROG))",
        "(\"TAIL_CALLS\",map_metadata(MapType::ProgramArray,4,4,2,0))",
        "(\"STACK_GUARD\",map_metadata(MapType::ProgramArray,4,4,1,0))",
    ] {
        if !compact.contains(expected) {
            return Err(format!("exact policy-map metadata missing {expected}"));
        }
    }
    let compact_features: String = feature
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>()
        .replace(",)", ")");
    for expected in [
        "(\"ATTR_BOOL_BITS\",map_metadata(MapType::Hash,4,4,16,BPF_F_RDONLY_PROG))",
        "(\"PAIR_CALLS\",map_metadata(MapType::ProgramArray,4,4,1,0))",
    ] {
        if compact_features.matches(expected).count() != 1 {
            return Err(format!("feature policy-map metadata missing {expected}"));
        }
    }
    if compact_features.contains("TAIL_CALLS") {
        return Err("FEATURE_POLICY_MAPS must not contain TAIL_CALLS".into());
    }
    require_contract_marker(
        freeze,
        "if defers_freeze_until_loaded(name, &meta)",
        "deferred freeze for read-only arrays and TAIL_CALLS",
    )?;
    // STACK_GUARD is frozen with the other published maps, before any
    // program loads, and only after its one slot reads back empty.
    require_before(
        freeze,
        "require_empty_stack_guard(map)?;",
        "freeze_map(name, map)?;",
        "STACK_GUARD emptiness before its freeze",
    )?;
    // The rule itself, not the two names it happened to cover: freezing a
    // multi-entry BPF_F_RDONLY_PROG array before its readers load makes
    // BPF_PROG_LOAD fail with the kernel's internal ENOTSUPP.
    for marker in [
        "name == TAIL_POLICY_MAP",
        "name == PAIR_POLICY_MAP",
        "matches!(meta.map_type, MapType::Array)",
        "meta.flags & BPF_F_RDONLY_PROG != 0",
        "meta.max_entries != 1",
    ] {
        require_contract_marker(defers, marker, "deferred-freeze rule")?;
    }
    for marker in [
        "map_type: info.map_type()?",
        "key_size: info.key_size()",
        "value_size: info.value_size()",
        "max_entries: info.max_entries()",
        "flags: info.map_flags()",
    ] {
        require_contract_marker(read_meta, marker, "exact policy-map metadata reader")?;
    }
    require_contract_marker(
        compare_meta,
        "if actual != expected",
        "exact policy-map metadata comparison",
    )?;
    for marker in [
        "for (name, expected) in BASE_POLICY_MAPS",
        "for (name, expected) in FEATURE_POLICY_MAPS",
        "{name} must be absent from the default eBPF object",
    ] {
        require_contract_marker(policy_maps, marker, "exact policy-map metadata validator")?;
    }
    require_before(
        prepare_inner,
        "validate_policy_maps(&ebpf, object_has_unsafe)",
        "crate::scope::publish(",
        "exact policy-map metadata before publication",
    )
}

fn check_timed_dequeue(body: &str) -> Result<(), String> {
    require_before(
        body,
        "let before_ns = io.now_ns().map_err(TimedDequeueError::Failure)?;",
        "let item = io.dequeue().map_err(TimedDequeueError::Failure)?;",
        "clock before each discovery dequeue",
    )?;
    require_before(
        body,
        "let item = io.dequeue().map_err(TimedDequeueError::Failure)?;",
        "let after_ns = io.now_ns().map_err(TimedDequeueError::Failure)?;",
        "clock after each discovery dequeue",
    )
}

fn check_scheduling_contract(ordinary: &str, journal: &str) -> Result<(), String> {
    require_contract_marker(
        ordinary,
        "attach_targets_observed_with_roots(",
        "ordinary attachment delegates to common root scheduler",
    )?;
    require_contract_marker(
        ordinary,
        "StaticRoots::Detailed,",
        "ordinary attachment selects Detailed roots",
    )?;
    let return_attach = "attach(slot_return, slot, slot_attach_point(slot))";
    require_before(
        journal,
        "collect::<Result<Vec<_>>>()?",
        return_attach,
        "ABI resolution before helper-mediated return attachment",
    )?;
    require_contract_marker(
        journal,
        "let return_program = if roots == StaticRoots::CounterBanks {\n        \"p11_counter_bank_return\"\n    } else {\n        \"p11_return\"\n    };",
        "selected return root",
    )?;
    require_before(
        journal,
        return_attach,
        "for program in entry_programs {",
        "return-before-entry attachment",
    )?;
    require_before(
        journal,
        "for program in entry_programs {",
        "attach(program, slot, slot_attach_point(slot))",
        "selected-entry shared slot attach point",
    )?;
    require_contract_marker(
        journal,
        "!return_attached.contains(&slot.index)",
        "return failure entry suppression",
    )
}

fn check_cookie_sections(constructor: &str, attach_targets: &str) -> Result<(), String> {
    const COOKIE: &str = "cookie: Some(attach_cookie(slot.index, slot.descriptor_index)),";
    if constructor.matches(COOKIE).count() != 1 {
        return Err("slot attach point must construct exactly one shared descriptor cookie".into());
    }
    // Multi-point call shape since the vendored Aya p2 backport
    // (`UProbe::attach(points, ..)`); the guarded property — the Aya
    // uprobe attachment lives in `attach_targets` — is unchanged.
    require_contract_marker(
        attach_targets,
        "prog.attach([point]",
        "Aya uprobe attachment",
    )
}

fn check_abi_wrapper(block: &str) -> Result<(), String> {
    // The block alone is verbatim: the `#[doc(hidden)]` attribute line
    // stays pinned by a contains check on the file, and the signature
    // argument names and types stay pinned by the body's own uses plus
    // the example-row callers (any rename breaks the verbatim block or
    // fails to compile).
    let direct = "\n    prepare_identity(ebpf, &Scope::Pid(pid.get()), None, LOADER_GATE_BUILD)\n";
    if block != direct {
        return Err(
            "qualification identity wrapper must directly return unowned PID-scoped preparation"
                .into(),
        );
    }
    Ok(())
}

fn check_profile_run(profile: &str) -> Result<(), String> {
    require_contract_marker(
        profile,
        "let mut collection = metrics::CaptureCollection::new(counter_inputs);",
        "profile collection owner",
    )?;
    let tick = contract_section(profile, "let tick = ", "let mut finish_context =")?;
    require_before(
        tick,
        "profile_tick_snapshot(tick_frame, snapshot_cache, || {",
        "collection.fresh(",
        "profile live collection under cache gate",
    )?;
    require_contract_marker(
        tick,
        "context.1, context.0.plan(), context.0.pinned(), profile,",
        "profile live collection uses actual Session and retained plan",
    )?;
    let terminal = profile
        .split_once("fn run_terminal(")
        .ok_or("missing profile terminal callback")?
        .1;
    require_contract_marker(
        terminal,
        "context\n        .6\n        .terminal(context.1, context.0.plan(), context.0.pinned(), profile)",
        "profile terminal collection owner",
    )
}

#[allow(clippy::too_many_arguments)]
fn check_projection_bodies(
    fresh: &str,
    terminal: &str,
    acquire: &str,
    fresh_with: &str,
    terminal_with: &str,
    from_counter: &str,
) -> Result<(), String> {
    require_contract_marker(
        fresh,
        "self.acquire(session, plan, pins, profile, false)",
        "live collection dispatch",
    )?;
    require_contract_marker(
        terminal,
        "self.acquire(session, plan, pins, profile, true)",
        "terminal collection dispatch",
    )?;
    require_contract_marker(
        acquire,
        "let binding = session.counter_reader_binding();",
        "actual Session reader binding",
    )?;
    require_before(
        acquire,
        "if terminal {",
        "self.terminal_with(",
        "terminal dispatch",
    )?;
    require_contract_marker(acquire, "self.fresh_with(", "live collection dispatch")?;
    if acquire
        .matches(
            "binding,\n                super::counter_reader::read_bound,\n                legacy,",
        )
        .count()
        != 2
    {
        return Err("live and terminal must pass the actual binding and shared reader".into());
    }
    let legacy = contract_section(
        acquire,
        "let legacy = ||",
        "        };\n        if terminal {",
    )?;
    let (terminal_reads, live_reads) = legacy
        .split_once("} else {")
        .ok_or("missing legacy live reads")?;
    require_before(
        terminal_reads,
        "super::read_with_gaps(session, plan).map_err(LegacyReadFailure::slots)?",
        "super::kernel_evidence_with_gaps(session).map_err(LegacyReadFailure::kernel)?",
        "legacy terminal read order",
    )?;
    require_before(
        live_reads,
        "super::kernel_evidence_with_gaps(session).map_err(LegacyReadFailure::kernel)?",
        "super::read_with_gaps(session, plan).map_err(LegacyReadFailure::slots)?",
        "legacy live read order",
    )?;
    let ordinary = contract_section(
        fresh_with,
        "            Ok(None) => {",
        "            binding => {",
    )?;
    for marker in [
        "if self.counter.is_some()",
        "legacy()?",
        "if !profile {\n                    kernel.ring_loss = 0;",
    ] {
        require_contract_marker(
            ordinary,
            marker,
            "ordinary collection preserves legacy mode",
        )?;
    }
    if fresh_with.matches("legacy()?").count() != 1 {
        return Err("only an absent actual binding may invoke the legacy reader".into());
    }
    for marker in [
        "Ok(Some(binding)) => acquire(binding, plan, pins, limits, reserve)",
        "Err(ReadStage::BankQuarantined)",
        "Err(_) => Err(ReadStage::BankRouting)",
    ] {
        require_contract_marker(fresh_with, marker, "present counter binding stays closed")?;
    }
    require_contract_marker(
        terminal_with,
        "self.fresh_with(",
        "terminal acquires a fresh observation",
    )?;
    if terminal_with.contains('?') {
        return Err(
            "terminal must return the fresh observation directly instead of propagating it".into(),
        );
    }
    if terminal_with.contains("require_terminal") {
        return Err("terminal must publish stale, not reject it via require_terminal".into());
    }
    require_contract_marker(
        from_counter,
        "!snapshot.has_data()",
        "terminal fails only without an acquired snapshot",
    )?;
    require_contract_marker(
        from_counter,
        "counter collection unavailable",
        "unavailable terminal without data",
    )
}

fn check_export_planning(body: &str) -> Result<(), String> {
    for marker in [
        "export_attach_cookie(object.0, context_case_id, hook_id)",
        "collected.required_seed_complete = false",
        "self.mark_partial(",
    ] {
        require_contract_marker(body, marker, "export planning")?;
    }
    if body.contains("unwrap_or(u64::from(hook_id))") {
        return Err("export planning must not fall back to the hook id".into());
    }
    Ok(())
}

fn check_prearm_plan(plan: &str) -> Result<(), String> {
    require_before(
        plan,
        "prearm_witness::start(",
        "set_scope_start_ns(",
        "discover_plan",
    )
}

fn check_prearm_session(session: &str) -> Result<(), String> {
    require_before(
        session,
        "finish_start_capture_attempt(",
        "finalize_prearm_witness(",
        "start_session_with",
    )?;
    let finalize = session
        .find("finalize_prearm_witness(")
        .ok_or("start_session_with finalizes the witness")?;
    let ret = session
        .rfind("Ok(session)")
        .ok_or("start_session_with returns the session")?;
    if finalize < ret {
        Ok(())
    } else {
        Err("finalize must precede the return in start_session_with".into())
    }
}

fn check_run_order(caller_body: &str, caller_idx: usize, def_idx: usize) -> Result<(), String> {
    require_contract_marker(caller_body, ".start_session(", "run session start call")?;
    if caller_idx < def_idx {
        Ok(())
    } else {
        Err("run.rs".into())
    }
}
