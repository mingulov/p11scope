
const TABLED_PROVIDER_C: &str = r#"
#include <stddef.h>
__attribute__((visibility("default")))
int P11S_fn_a(void) { return 11; }
__attribute__((visibility("default")))
int P11S_fn_b(void) { return 22; }
__attribute__((visibility("default")))
int P11S_fn_c(void) { return 33; }
__attribute__((visibility("default")))
int P11S_fn_d(void) { return 44; }
struct p11s_function_list {
    unsigned char major;
    unsigned char minor;
    unsigned char reserved[6];
    void *slots[68];
};
__attribute__((visibility("default"))) struct p11s_function_list P11S_function_list = {
    2, 40, {0}, { P11S_fn_a, P11S_fn_b, P11S_fn_c }
};
__attribute__((visibility("default"), noinline))
int C_GetFunctionList(void **out) {
    if (out != NULL) *out = &P11S_function_list;
    return 0;
}
__attribute__((visibility("default"), noinline))
int C_GetInterfaceList(void *out, unsigned long *count) {
    if (out != NULL) *(void **)out = NULL;
    if (count != NULL) *count = 0;
    return 0;
}
__attribute__((visibility("default"), noinline))
int C_GetInterface(const char *name, void *version, void **out, unsigned long flags) {
    (void)name; (void)version; (void)flags;
    if (out != NULL) *out = NULL;
    return 0;
}
"#;

const TABLED_RUNNER_C: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    if (getenv("P11S_REEXEC") != NULL) {
        unsetenv("P11S_REEXEC");
        if (write(1, "E", 1) != 1) return 9;
    }
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) return 3;
    void *additional = NULL;
    char command;
    while (read(0, &command, 1) == 1) {
        if (command == 'r') {
            if (write(1, "R", 1) != 1) return 15;
            continue;
        }
        if (command == 's' || command == 'd') {
            setenv("P11S_REEXEC", "1", 1);
            char alternate[4096];
            const char *target = argv[0];
            if (command == 'd') {
                if (strlen(argv[0]) + 6 >= sizeof(alternate)) return 10;
                strcpy(alternate, argv[0]); strcat(alternate, ".copy");
                target = alternate;
            }
            execl(target, argv[0], argv[1], argv[2], (char *)NULL);
            fprintf(stderr, "tabled-runner: exec %s failed: %s\n", target, strerror(errno));
            return 8;
        }
        if (command == 'a') {
            additional = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
            if (additional == NULL) return 11;
            if (write(1, "A", 1) != 1) return 12;
            continue;
        }
        if (command == 'm') {
            int code = memfd_create("jit", 0);
            if (code < 0 || ftruncate(code, 4096) != 0) return 15;
            if (mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, code, 0) == MAP_FAILED) return 16;
            if (write(1, "M", 1) != 1) return 17;
            continue;
        }
        if (command == 't') {
            char *table = dlsym(handle, "P11S_function_list");
            void *function = dlsym(handle, "P11S_fn_d");
            if (table == NULL || function == NULL) return 13;
            ((void **)(table + 8))[3] = function;
            if (write(1, "T", 1) != 1) return 14;
            continue;
        }
        if (command != 'c') return 5;
        dlclose(handle);
        handle = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
        if (handle == NULL) return 4;
        if (write(1, "C", 1) != 1) return 6;
    }
    if (additional != NULL) dlclose(additional);
    dlclose(handle);
    return 0;
}
"#;

fn compile_tabled_provider(dir: &std::path::Path, stem: &str) -> PathBuf {
    let source = dir.join(format!("{stem}.c"));
    let library = dir.join(format!("{stem}.so"));
    std::fs::write(&source, TABLED_PROVIDER_C).unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    library
}

fn wait_tabled_mapping(pid: u32, library: &std::path::Path) {
    for _ in 0..200 {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
        if maps.contains(library.to_str().unwrap()) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!(
        "the tabled provider {} never mapped in {pid}",
        library.display()
    );
}

fn wait_tabled_ready(
    child: &mut std::process::Child,
    library: &std::path::Path,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind, Read as _};
    use std::os::fd::AsRawFd as _;

    // The mapping can become visible while dlopen still runs constructors.
    // This pure command is answered only after dlopen returns; it invokes no
    // provider getter or API and leaves the table unchanged.
    child.stdin.as_mut().unwrap().write_all(b"r")?;
    let output = child.stdout.as_mut().unwrap();
    if !system_scope_poll_fd(output.as_raw_fd(), std::time::Duration::from_secs(5))? {
        return Err(Error::new(ErrorKind::TimedOut, "tabled readiness expired"));
    }
    let mut ack = [0];
    output.read_exact(&mut ack)?;
    if ack != *b"R" {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "unexpected tabled readiness acknowledgement",
        ));
    }
    wait_tabled_mapping(child.id(), library);
    Ok(())
}

fn compile_tabled_runner(dir: &std::path::Path) -> PathBuf {
    let source = dir.join("tabled-runner.c");
    let runner = dir.join("tabled-runner");
    std::fs::write(&source, TABLED_RUNNER_C).unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-o"])
            .arg(&runner)
            .arg(&source)
            .arg("-ldl")
            .status()
            .unwrap()
            .success()
    );
    runner
}

/// Copy a fixture executable that a test will later exec through a
/// waited-for `cp` child, never in-process: an in-process copy holds the
/// destination open for writing, and a concurrent fork from another test
/// thread inherits that fd — if the fork-child has not exec'd yet when the
/// test execs the copy, the exec fails with ETXTBSY. A child writer owns
/// the write fd privately, so no in-process fork can inherit it, and the
/// wait proves the fd is closed before any exec of the copy.
pub(crate) fn copy_executable_via_waited_child(source: &std::path::Path, target: &std::path::Path) {
    let status = std::process::Command::new("cp")
        .arg(source)
        .arg(target)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "cp {} {}: {status}",
        source.display(),
        target.display()
    );
}

/// Extend a fixture executable to `size` bytes through a waited-for
/// `truncate` child, never in-process: like the copy above, an in-process
/// size change holds the destination open for writing across concurrent
/// forks. Waited before any exec of the target.
pub(crate) fn truncate_executable_via_waited_child(target: &std::path::Path, size: u64) {
    let status = std::process::Command::new("truncate")
        .arg("-s")
        .arg(size.to_string())
        .arg(target)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "truncate -s {size} {}: {status}",
        target.display()
    );
}

/// Render a caught panic payload for message assertions: the loud-failure
/// path must name its operands, not merely panic.
fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|message| message.to_string())
        })
        .expect("panic payload carries a message")
}

#[test]
fn copy_executable_via_waited_child_reports_source_destination_and_status() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("missing-source");
    let target = dir.path().join("destination");
    let outcome = std::panic::catch_unwind(|| copy_executable_via_waited_child(&source, &target));
    let payload = outcome.expect_err("copying a missing source must fail loudly");
    let message = panic_message(&payload);
    assert!(
        message.contains(&source.display().to_string()),
        "failure names the source: {message:?}"
    );
    assert!(
        message.contains(&target.display().to_string()),
        "failure names the destination: {message:?}"
    );
    assert!(
        message.contains("exit status"),
        "failure names the exit status: {message:?}"
    );
}

#[test]
fn truncate_executable_via_waited_child_reports_target_size_and_status() {
    let dir = tempfile::tempdir().unwrap();
    // `truncate` creates a missing file, so the failure needs a missing
    // parent: the target can never be opened for writing.
    let target = dir.path().join("missing-parent").join("destination");
    let outcome = std::panic::catch_unwind(|| truncate_executable_via_waited_child(&target, 4096));
    let payload = outcome.expect_err("truncating an unopenable target must fail loudly");
    let message = panic_message(&payload);
    assert!(
        message.contains(&target.display().to_string()),
        "failure names the target: {message:?}"
    );
    assert!(
        message.contains("4096"),
        "failure names the size: {message:?}"
    );
    assert!(
        message.contains("exit status"),
        "failure names the exit status: {message:?}"
    );
}

impl TabledSeedProvider {
    fn grow_function_table(&mut self) {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        self.child.stdin.as_mut().unwrap().write_all(b"t").unwrap();
        let output = self.child.stdout.as_mut().unwrap();
        assert!(
            system_scope_poll_fd(output.as_raw_fd(), std::time::Duration::from_secs(5)).unwrap()
        );
        let mut ack = [0];
        output.read_exact(&mut ack).unwrap();
        assert_eq!(ack, *b"T");
    }

    fn copy_tabled_runner(&self) -> PathBuf {
        // Through the shared waited-child writer: an in-process copy would
        // hold the destination open for writing across concurrent forks.
        let target = self.dir.path().join("tabled-runner.copy");
        copy_executable_via_waited_child(&self.dir.path().join("tabled-runner"), &target);
        target
    }

    fn reexec(&mut self, different: bool) {
        if different {
            self.copy_tabled_runner();
        }
        self.reexec_handshake(different);
    }

    /// Negative control for the reexec ack path: hold the copy open for
    /// writing across the `d` handshake, so the runner's exec of it
    /// deterministically fails and the child exits before the `E` ack.
    /// Used only by the exec-failure report test.
    fn reexec_with_held_copy(&mut self) {
        let target = self.copy_tabled_runner();
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&target)
            .unwrap();
        self.reexec_handshake(true);
        std::mem::drop(held);
    }

    fn reexec_handshake(&mut self, different: bool) {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        self.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(if different { b"d" } else { b"s" })
            .unwrap();
        let ack_error = {
            let output = self.child.stdout.as_mut().unwrap();
            assert!(
                system_scope_poll_fd(output.as_raw_fd(), std::time::Duration::from_secs(5))
                    .unwrap()
            );
            let mut ack = [0];
            match output.read_exact(&mut ack) {
                Ok(()) => {
                    assert_eq!(ack, *b"E");
                    None
                }
                Err(error) => Some(error),
            }
        };
        if let Some(error) = ack_error {
            panic!("{}", reexec_ack_report(&mut self.child, different, &error));
        }
        wait_tabled_ready(&mut self.child, &self.dir.path().join("tabled-provider.so")).unwrap();
    }

    fn spawn_peer(&mut self, stem: &str) -> (u32, PathBuf) {
        let library = compile_tabled_provider(self.dir.path(), stem);
        (self.spawn_peer_library(&library), library)
    }

    fn spawn_peer_library(&mut self, library: &std::path::Path) -> u32 {
        let child = std::process::Command::new(self.dir.path().join("tabled-runner"))
            .arg(library)
            .arg(self.dir.path().join("tabled-replacement.so"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap();
        let pid = child.id();
        self.peers.push(child);
        wait_tabled_ready(self.peers.last_mut().unwrap(), library).unwrap();
        pid
    }

    fn replace_mapped_provider(&mut self) -> PathBuf {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        let replacement = compile_tabled_provider(self.dir.path(), "tabled-replacement");
        self.child.stdin.as_mut().unwrap().write_all(b"c").unwrap();
        let output = self.child.stdout.as_mut().unwrap();
        assert!(
            system_scope_poll_fd(output.as_raw_fd(), std::time::Duration::from_secs(5)).unwrap()
        );
        let mut ack = [0];
        output.read_exact(&mut ack).unwrap();
        assert_eq!(ack, *b"C");
        replacement
    }
}

/// Report a failed reexec ack read with the child's exit state: when the
/// runner's exec fails it exits before the `E` ack, which surfaces here as
/// EOF. Name that exec failure instead of the bare EOF.
fn reexec_ack_report(
    child: &mut std::process::Child,
    different: bool,
    error: &std::io::Error,
) -> String {
    let target = if different {
        "the tabled-runner.copy"
    } else {
        "the tabled-runner"
    };
    // The ack arrived as EOF, so the child has closed its stdout: it is
    // exiting or dead. Still, its exit may not be reaped-reportable yet —
    // the kernel closes fds before the zombie is visible, and a parent that
    // calls try_wait immediately after EOF can observe the mid-exit child
    // as alive. Settle briefly so the report names the real exit status.
    // This grace only runs on this already-failing path and never hangs.
    let mut waited = child.try_wait();
    for _ in 0..20 {
        if !matches!(waited, Ok(None)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        waited = child.try_wait();
    }
    match waited {
        Ok(Some(status)) => format!(
            "tabled-runner failed to exec {target} (child {status}) before the reexec ack: {error}"
        ),
        Ok(None) => format!("tabled-runner is alive but the reexec ack read failed: {error}"),
        Err(wait_error) => format!(
            "the reexec ack read failed ({error}) and the child state is unknown ({wait_error})"
        ),
    }
}

fn loaded_tabled_provider() -> (TabledSeedProvider, ProcessView, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let library = compile_tabled_provider(dir.path(), "tabled-provider");
    let runner = compile_tabled_runner(dir.path());
    let child = std::process::Command::new(&runner)
        .arg(&library)
        .arg(dir.path().join("tabled-replacement.so"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut fixture = TabledSeedProvider {
        child,
        peers: Vec::new(),
        dir,
    };
    wait_tabled_ready(&mut fixture.child, &library).unwrap();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let library = fixture.dir.path().join("tabled-provider.so");
    (fixture, view, library)
}

/// The setup tick for the exec-rearm routes: one ordinary batch that must
/// leave every requested view scanned and armed before the test body runs.
/// Setup is not a pacing test: the production tick quantum may
/// legitimately defer a later view's scan to the next tick (disclosed,
/// refresh retained), which would make the routes' armed-loader
/// precondition wall-clock dependent on a loaded host. Pin the
/// unreachable extreme, matching the dedicated quantum tests' use of
/// extremes; pacing itself stays covered there.
fn apply_unpaced_setup_tick(
    engine: &mut Engine,
    session: &mut ScriptedSession,
) -> Result<DiscoveryBatchOutcome> {
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    apply_ordinary_batch(engine, session, Vec::new())
}

/// H6 slice 1 route: a PID capture whose static plan, loader and exports all
/// come from the real inventory tick over a live tabled-provider child — no
/// hand-built modules, so the post-exec rescan re-accepts the same facts.
fn exec_rearm_pid_route() -> (TabledSeedProvider, Engine, ScriptedSession) {
    let (fixture, view, library) = loaded_tabled_provider();
    let pid = view.pid();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.ids.set_next(1);
    engine.inputs.module_hints = vec![library];
    engine.view_table.views.push(view);
    let mut session = ScriptedSession::default();
    session.dynamic_attach_reports_added = true;
    assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
    let outcome = apply_unpaced_setup_tick(&mut engine, &mut session)
        .expect("the initial inventory tick applies");
    assert!(
        outcome.required_complete,
        "the initial tick must complete: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine.publish.plan.slots.is_empty(),
        "the real scan must attach static targets to rearm"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(ProcessViewId::for_test(0)).len(),
        1,
        "the initial tick arms the provider loader"
    );
    (fixture, engine, session)
}

/// H6 slice 1 twin route: two live provider children under one cgroup scope,
/// each mapping a distinct provider file so their static slots are disjoint.
fn exec_rearm_cgroup_twin_route() -> (
    TabledSeedProvider,
    Engine,
    ScriptedSession,
    tempfile::TempDir,
) {
    exec_rearm_global_twin_route(false, false)
}

fn exec_rearm_global_twin_route(
    system: bool,
    shared: bool,
) -> (
    TabledSeedProvider,
    Engine,
    ScriptedSession,
    tempfile::TempDir,
) {
    let (mut fixture, view, library0) = loaded_tabled_provider();
    let pid0 = view.pid();
    let (pid1, library1) = if shared {
        (fixture.spawn_peer_library(&library0), library0.clone())
    } else {
        fixture.spawn_peer("tabled-sibling")
    };
    let peer_view = ProcessView::open(ProcessViewId::for_test(1), pid1).unwrap();
    let (cgroup_engine, scope_dir) = engine_over_cgroup_naming(&[pid0, pid1]);
    let mut engine = Engine::empty();
    engine.inputs.scope = if system {
        // Only the two retained, explicitly requested views are rescanned;
        // the system enumeration cannot admit unrelated host processes.
        engine.turnover.max_scan_pids = 0;
        Scope::System
    } else {
        cgroup_engine.inputs.scope
    };
    engine.view_table.ids.set_next(2);
    engine.inputs.module_hints = vec![library0, library1];
    engine.view_table.views.push(view);
    engine.view_table.views.push(peer_view);
    engine.seed_initial_cgroup_views();
    let mut session = ScriptedSession::default();
    session.dynamic_attach_reports_added = true;
    assert!(engine.request_refresh(pid0, crate::attach::monotonic_ns()));
    assert!(engine.request_refresh(pid1, crate::attach::monotonic_ns()));
    let outcome = apply_unpaced_setup_tick(&mut engine, &mut session)
        .expect("the initial cgroup tick applies");
    assert!(
        outcome.required_complete,
        "the initial cgroup tick must complete: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine.publish.plan.slots.is_empty(),
        "the real scan must attach static targets to rearm"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(ProcessViewId::for_test(0)).len(),
        1,
        "the initial tick arms the first provider loader"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(ProcessViewId::for_test(1)).len(),
        1,
        "the initial tick arms the sibling provider loader"
    );
    (fixture, engine, session, scope_dir)
}

/// The setup tick must arm both twin loaders even when the scheduler's
/// preset quantum is already expired: route setup is not a pacing test,
/// and its armed-loader precondition must not depend on how much wall
/// time the first scan happens to take on a loaded host. Extremes only —
/// the preset is either already expired or, once the setup tick runs,
/// unreachable — so this never reads a wall clock for its verdict.
#[test]
fn twin_route_setup_tick_arms_both_loaders_past_an_expired_quantum() {
    let (mut fixture, view, library0) = loaded_tabled_provider();
    let pid0 = view.pid();
    let (pid1, library1) = fixture.spawn_peer("tabled-sibling");
    let peer_view = ProcessView::open(ProcessViewId::for_test(1), pid1).unwrap();
    let (cgroup_engine, _scope_dir) = engine_over_cgroup_naming(&[pid0, pid1]);
    let mut engine = Engine::empty();
    engine.inputs.scope = cgroup_engine.inputs.scope;
    engine.view_table.ids.set_next(2);
    engine.inputs.module_hints = vec![library0, library1];
    engine.view_table.views.push(view);
    engine.view_table.views.push(peer_view);
    engine.seed_initial_cgroup_views();
    let mut session = ScriptedSession::default();
    session.dynamic_attach_reports_added = true;
    engine.scheduler.set_tick_quantum_ns_for_test(0);
    assert!(engine.request_refresh(pid0, crate::attach::monotonic_ns()));
    assert!(engine.request_refresh(pid1, crate::attach::monotonic_ns()));
    let outcome =
        apply_unpaced_setup_tick(&mut engine, &mut session).expect("the setup tick applies");
    assert_eq!(
        engine.loader_registry.ids_for_view(ProcessViewId::for_test(0)).len(),
        1,
        "the setup tick arms the first provider loader past the expired preset: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(ProcessViewId::for_test(1)).len(),
        1,
        "the setup tick arms the sibling provider loader past the expired preset: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        outcome.required_complete,
        "the setup tick must complete: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.refresh_queue.is_empty(),
        "both setup refreshes are served: {:?}",
        engine.refresh_queue
    );
}

#[test]
fn automatic_exec_global_links_survive_caller_exec() {
    for system in [false, true] {
        for shared in [false, true] {
            let (_fixture, mut engine, mut session, _scope_dir) =
                exec_rearm_global_twin_route(system, shared);
            let pid = engine.view_table.views[0].pid();
            let view = engine.view_table.views[0].id();
            let original = engine.view_table.views[0].view_admission();
            let sibling = engine.view_table.views[1].view_admission();
            let context = engine.loader_registry.ids_for_view(view)[0];
            let sibling_context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
            let slots = engine.publish.plan.slots.clone();
            let registered = engine.publish.capture_facts.module_keys.clone();
            let modules = engine.publish.capture_facts.history.modules.clone();
            let decoded = engine.publish.capture_facts.history.decoded.clone();
            let attaches: usize = session.attached_slots.iter().sum();
            assert!(!slots.is_empty());
            assert!(slots.iter().all(|slot| engine.publish.plan.is_active(slot.index)));
            let first_objects: BTreeSet<_> = engine
                .publish.modules
                .iter()
                .filter(|module| module.scanned.view == view)
                .map(|module| module.object)
                .collect();
            let sibling_objects: BTreeSet<_> = engine
                .publish.modules
                .iter()
                .filter(|module| module.scanned.view == ProcessViewId::for_test(1))
                .map(|module| module.object)
                .collect();
            assert_eq!(
                !first_objects.is_disjoint(&sibling_objects),
                shared,
                "the held provider twin must exercise its intended sharing"
            );

            let outcome =
                apply_ordinary_batch(&mut engine, &mut session, vec![exec_record_for(pid)])
                    .expect("the global exec refresh applies");
            assert!(outcome.required_complete);
            assert!(
                session.detached_slot_indices.iter().all(Vec::is_empty),
                "{} shared={shared}: unchanged global links detach: {:?}",
                engine.inputs.scope.kind(),
                session.detached_slot_indices
            );
            assert!(session.replaced_slot_indices.iter().all(Vec::is_empty));
            assert_eq!(session.attached_slots.iter().sum::<usize>(), attaches);
            assert_eq!(engine.publish.plan.slots, slots);
            assert!(slots.iter().all(|slot| engine.publish.plan.is_active(slot.index)));
            assert_eq!(engine.publish.capture_facts.module_keys, registered);
            assert_eq!(engine.publish.capture_facts.history.modules, modules);
            assert_eq!(engine.publish.capture_facts.history.decoded, decoded);
            assert!(original.same_allocation(&engine.view_table.views[0].view_admission()));
            assert!(sibling.same_allocation(&engine.view_table.views[1].view_admission()));
            assert_ne!(engine.loader_registry.ids_for_view(view), [context]);
            assert_eq!(
                engine.loader_registry.ids_for_view(ProcessViewId::for_test(1)),
                [sibling_context]
            );
            assert_eq!(
                engine.loader_context_state_for_test(sibling_context),
                Some("live")
            );
            let bindings: Vec<_> = engine
                .selection.selection_bindings
                .values()
                .filter(|binding| {
                    binding.context == sibling_context && binding.attached && !binding.retired
                })
                .collect();
            assert!(
                !bindings.is_empty(),
                "the sibling retains registered exports"
            );
            for binding in bindings {
                assert!(session.has_dynamic_export(
                    sibling_context,
                    (binding.object, binding.file_offset),
                    binding.id,
                    binding.abi,
                ));
            }
            assert!(!engine.view_table.exec_rearm_views.contains_key(&view));
            assert!(!engine.refresh_queue.contains_key(&pid));
            let scans = engine.turnover.deep_scans;
            apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
            assert_eq!(
                engine.turnover.deep_scans, scans,
                "settled global markers never rescan"
            );
            assert!(session.detached_slot_indices.iter().all(Vec::is_empty));
        }
    }
}

#[test]
fn automatic_exec_global_changed_plan_replaces_only_changed_targets() {
    for system in [false, true] {
        let (mut fixture, mut engine, mut session, _scope_dir) =
            exec_rearm_global_twin_route(system, false);
        let pid = engine.view_table.views[0].pid();
        let caller_objects: BTreeSet<_> = engine
            .publish.modules
            .iter()
            .filter(|module| module.scanned.view == ProcessViewId::for_test(0))
            .map(|module| module.object)
            .collect();
        let old: BTreeSet<_> = engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| caller_objects.contains(&slot.object))
            .map(|slot| slot.index)
            .collect();
        let sibling_slots: BTreeSet<_> = engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| !caller_objects.contains(&slot.object))
            .map(|slot| slot.index)
            .collect();
        assert!(!old.is_empty() && !sibling_slots.is_empty());
        let attaches: usize = session.attached_slots.iter().sum();
        let original = engine.view_table.views[0].view_admission();
        let decoded = engine.publish.capture_facts.history.decoded.clone();
        let sibling_context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];

        // The child really unmaps its provider and maps another held file.
        // The ordinary new/retire delta replaces its physical targets;
        // the global exec exemption must not retain a changed plan.
        let replacement = fixture.replace_mapped_provider();
        engine.inputs.module_hints.push(replacement.clone());
        let outcome =
            apply_ordinary_batch(&mut engine, &mut session, vec![exec_record_for(pid)]).unwrap();
        assert!(outcome.required_complete);
        let detached: BTreeSet<_> = session
            .detached_slot_indices
            .iter()
            .flatten()
            .copied()
            .collect();
        let replaced: BTreeSet<_> = session
            .replaced_slot_indices
            .iter()
            .flatten()
            .copied()
            .collect();
        assert_eq!(detached, old);
        assert!(replaced.is_empty(), "no unchanged target is force-replaced");
        assert!(old.iter().all(|index| !engine.publish.plan.is_active(*index)));
        assert!(
            sibling_slots
                .iter()
                .all(|index| engine.publish.plan.is_active(*index))
        );
        let objects: BTreeSet<_> = engine
            .publish.modules
            .iter()
            .filter(|module| module.scanned.path == replacement.display().to_string())
            .map(|module| module.object)
            .collect();
        assert!(!objects.is_empty());
        let new: Vec<_> = engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| objects.contains(&slot.object))
            .collect();
        assert!(!new.is_empty());
        assert!(new.iter().all(|slot| engine.publish.plan.is_active(slot.index)));
        assert_eq!(
            session.attached_slots.iter().sum::<usize>() - attaches,
            new.len()
        );
        assert!(original.same_allocation(&engine.view_table.views[0].view_admission()));
        assert_eq!(
            engine.loader_registry.ids_for_view(ProcessViewId::for_test(1)),
            [sibling_context]
        );
        assert!(engine.publish.capture_facts.history.decoded.is_superset(&decoded));
        assert!(!engine.view_table.exec_rearm_views.contains_key(&ProcessViewId::for_test(0)));
        assert!(!engine.refresh_queue.contains_key(&pid));
    }
}

#[test]
fn automatic_exec_global_aborted_refresh_retries_and_settles() {
    for system in [false, true] {
        let (_fixture, mut engine, mut session, _scope_dir) =
            exec_rearm_global_twin_route(system, true);
        let pid = engine.view_table.views[0].pid();
        let view = engine.view_table.views[0].id();
        let slots = engine.publish.plan.slots.clone();
        let modules = engine.publish.capture_facts.history.modules.clone();
        let sibling_context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
        let preflights = session.preflight_targets.borrow().len();
        session.refuse_preflights([false, true]);
        apply_ordinary_batch(&mut engine, &mut session, vec![exec_record_for(pid)]).unwrap();
        assert_eq!(session.preflight_targets.borrow().len(), preflights + 2);
        assert!(engine.view_table.exec_rearm_views.contains_key(&view));
        let request = engine.refresh_queue[&pid].clone();
        assert_eq!(request.owner, Some(view));
        assert!(session.detached_slot_indices.iter().all(Vec::is_empty));

        let retry = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        assert!(retry.required_complete);
        assert!(!engine.view_table.exec_rearm_views.contains_key(&view));
        assert!(!engine.refresh_queue.contains_key(&pid));
        assert_eq!(engine.publish.plan.slots, slots);
        assert!(slots.iter().all(|slot| engine.publish.plan.is_active(slot.index)));
        assert_eq!(engine.publish.capture_facts.history.modules, modules);
        assert_eq!(
            engine.loader_registry.ids_for_view(ProcessViewId::for_test(1)),
            [sibling_context]
        );
        let refreshed = engine.loader_registry.ids_for_view(view);

        // A later EXEC owns fresh refresh work; it completes once, and an
        // idle batch cannot revive either the aborted or the settled marker.
        let repeated =
            apply_ordinary_batch(&mut engine, &mut session, vec![exec_record_for(pid)]).unwrap();
        assert!(repeated.required_complete);
        assert_ne!(engine.loader_registry.ids_for_view(view), refreshed);
        assert!(!engine.view_table.exec_rearm_views.contains_key(&view));
        assert!(!engine.refresh_queue.contains_key(&pid));
        let scans = engine.turnover.deep_scans;
        apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        assert_eq!(engine.turnover.deep_scans, scans);
        assert!(session.detached_slot_indices.iter().all(Vec::is_empty));
        assert!(session.replaced_slot_indices.iter().all(Vec::is_empty));
        assert_eq!(engine.publish.plan.slots, slots);
    }
}
