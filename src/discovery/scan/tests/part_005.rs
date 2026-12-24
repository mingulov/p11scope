
/// A fallback pin (no pidfd) cannot see zombies through its
/// start-time comparison, but leader-Z still proves only the
/// leader dead: a dead leader with a live member keeps the live
/// group's errno'd refusal loud and counted. Only a reaped pid
/// (`kill` `ESRCH`, hidepid-proof) silences without pidfd
/// authority.
#[test]
fn mem_eacces_on_dead_leader_with_fallback_pin_stays_unavailable() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "fixture precondition: the leader is Z"
    );
    assert!(
        crate::process::generation_dead(pid),
        "fixture precondition: leader-Z reads dead via the bare pid"
    );
    let view = crate::process::start_time_pinned_process_view_for_test(ProcessViewId::for_test(78), pid)
        .expect("a cold view opens through the live survivor");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "fixture precondition: the whole group still runs via the pin"
    );
    assert!(
        view.retained_pin().pidfd().is_err(),
        "fixture precondition: a fallback pin without pidfd authority"
    );
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let mut io = MemErrnoFixture {
        maps,
        mem_errno: libc::EACCES,
    };
    let result = scan_process_view_with_io(
        &ScanRequest {
            pid,
            hints: &[],
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut io,
    );
    let outcome = result.expect("EACCES mem on a live group must stay loud, not take Err");
    assert_eq!(
        outcome.unavailable_reason(),
        Some("ptrace"),
        "dead leader + live member refusal stays loud: {outcome:?}"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == format!("/proc/{pid}/mem")),
        "dead leader + live member refusal stays counted: {:?}",
        outcome.skipped()
    );
    group.call_three();
}

/// Non-exit cold-proof failures are never an exit, even with the
/// leader at Z: budget, deadline, metadata I/O, namespace and
/// ambiguity refusals stay loud and counted with their own
/// reason. Only the known exit-churn messages may silence.
#[test]
fn mem_non_exit_cold_proof_failures_stay_loud() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "fixture precondition: the leader is Z"
    );
    assert!(
        crate::process::generation_dead(pid),
        "fixture precondition: leader-Z reads dead via the bare pid"
    );
    let view = ProcessView::open(ProcessViewId::for_test(79), pid)
        .expect("a cold view opens through the live survivor");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "fixture precondition: the whole group still runs via the pin"
    );
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let loud: &[(&str, &str)] = &[
        (
            "budget",
            "capture discovery work ceiling reached; remaining provider bytes were not scanned",
        ),
        (
            "deadline",
            "cold process filesystem proof deadline exhausted",
        ),
        (
            "metadata io",
            "cold process filesystem metadata I/O is unavailable",
        ),
        (
            "metadata unreadable",
            "cold process filesystem metadata unreadable: Input/output error (os error 5)",
        ),
        (
            "census io",
            "cold process task census unavailable: Input/output error (os error 5)",
        ),
        (
            "namespace",
            "cannot identify process mount namespace: Permission denied (os error 13)",
        ),
        (
            "ambiguity",
            "cold process filesystem is ambiguous: live members do not share one mount namespace and root",
        ),
        (
            "membership",
            "cold process member no longer proves original group membership",
        ),
        (
            "fresh custody",
            "a retained view crossed leader exit and requires fresh member custody",
        ),
    ];
    for (label, message) in loud {
        let mut io = MemMsgFixture {
            maps: maps.clone(),
            message: message.to_string(),
        };
        let result = scan_process_view_with_io(
            &ScanRequest {
                pid,
                hints: &[],
                hooks: &HookRegistry::builtin(),
            },
            &view,
            &mut CaptureWorkBudget::default(),
            &mut io,
        );
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(error) => panic!("{label} mem failure must stay loud, not take Err: {error}"),
        };
        assert_eq!(
            outcome.unavailable_reason(),
            Some("unreadable"),
            "{label} mem failure must stay loud: {outcome:?}"
        );
        assert!(
            outcome.skipped().iter().any(|skip| {
                skip.subject == format!("/proc/{pid}/mem") && skip.reason == *message
            }),
            "{label} mem failure stays counted with its own reason: {:?}",
            outcome.skipped()
        );
    }
    group.call_three();
}

/// Guard for the allowlist above: the known cold exit-churn
/// messages still take the silent exited path while the leader
/// reads dead, so dying children never latch a global
/// `scan_unavailable`.
#[test]
fn mem_known_exit_churn_stays_silent() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "fixture precondition: the leader is Z"
    );
    let view = ProcessView::open(ProcessViewId::for_test(80), pid)
        .expect("a cold view opens through the live survivor");
    let maps = b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec();
    let churn: &[&str] = &[
        "cold process filesystem requires the original leader at Z",
        "cold process task census contains an unproven or exiting member",
        "cold process leader generation or Z boundary changed",
        "cold process task census changed; filesystem remains unproven",
        "cold process member generation or liveness changed",
        "cold process member changed while its filesystem was checked",
        "cold process member changed during directory acquisition",
        "cold process filesystem has no proven live nonleader",
        "original process exited while its filesystem was identified",
        "original process exited during filesystem access",
    ];
    for message in churn {
        let mut io = MemMsgFixture {
            maps: maps.clone(),
            message: message.to_string(),
        };
        let result = scan_process_view_with_io(
            &ScanRequest {
                pid,
                hints: &[],
                hooks: &HookRegistry::builtin(),
            },
            &view,
            &mut CaptureWorkBudget::default(),
            &mut io,
        );
        let error = match result {
            Err(error) => error,
            Ok(outcome) => panic!("{message} must stay silent: {outcome:?}"),
        };
        assert!(
            error.contains(&format!("pid {pid} exited before discovery")),
            "{message}: {error}"
        );
    }
    group.call_three();
}

/// Guard for the `ENOENT` proof: a reaped pid still takes the
/// silent exited path. The view opens on the live child; the
/// kill plus reap proves the end before the decision runs.
#[test]
fn mem_enoent_after_reap_takes_the_exited_path() {
    use crate::fixture_guard::DieWithParent as _;
    use std::process::Command;
    let mut child = Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("a sleeper spawns");
    let pid = child.id();
    let view = ProcessView::open(ProcessViewId::for_test(81), pid).expect("a view opens on the live child");
    child.kill().expect("the child dies on demand");
    child.wait().expect("the child is reaped");
    assert!(
        crate::process::process_proven_exited(pid),
        "fixture precondition: the pid names no process"
    );
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "fixture precondition: the pin proves the original exited"
    );
    assert!(
        mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::ENOENT), None),
        "ENOENT after a proven reap takes the exited path"
    );
}

/// Equivalence: `ENOENT` on a fallback-pinned reaped pid takes the
/// exited path before and after the exit-proof consolidation — the
/// reap proves the end.
#[test]
fn mem_enoent_on_a_fallback_pinned_reaped_pid_takes_the_exited_path() {
    use crate::fixture_guard::DieWithParent as _;
    use std::process::Command;
    let mut child = Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("a sleeper spawns");
    let pid = child.id();
    let view = crate::process::start_time_pinned_process_view_for_test(ProcessViewId::for_test(83), pid)
        .expect("a fallback view opens on the live child");
    child.kill().expect("the child dies on demand");
    child.wait().expect("the child is reaped");
    assert!(
        crate::process::process_proven_exited(pid),
        "fixture precondition: the pid names no process"
    );
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "fixture precondition: the pin reads the reap as exited"
    );
    assert!(
        mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::ENOENT), None),
        "ENOENT after a proven reap takes the exited path"
    );
}

/// Equivalence: `ENOENT` on a fallback-pinned live process stays loud
/// before and after the consolidation — nothing proves an exit.
#[test]
fn mem_enoent_on_a_fallback_pinned_live_process_stays_unavailable() {
    let pid = std::process::id();
    let view = crate::process::start_time_pinned_process_view_for_test(ProcessViewId::for_test(84), pid)
        .expect("a fallback view opens on the live process");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "fixture precondition: the pin proves the process alive"
    );
    assert!(
        !mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::ENOENT), None),
        "ENOENT on a live fallback view stays loud"
    );
}

/// Equivalence: an errno'd refusal on a fallback-pinned reaped pid
/// takes the exited path before and after the consolidation — the
/// reap proves the end.
#[test]
fn mem_eacces_on_a_fallback_pinned_reaped_pid_takes_the_exited_path() {
    use crate::fixture_guard::DieWithParent as _;
    use std::process::Command;
    let mut child = Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("a sleeper spawns");
    let pid = child.id();
    let view = crate::process::start_time_pinned_process_view_for_test(ProcessViewId::for_test(85), pid)
        .expect("a fallback view opens on the live child");
    child.kill().expect("the child dies on demand");
    child.wait().expect("the child is reaped");
    assert!(
        crate::process::process_proven_exited(pid),
        "fixture precondition: the pid names no process"
    );
    assert!(
        mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::EACCES), None),
        "EACCES after a proven reap takes the exited path"
    );
}

/// Tier-3 review I2: pid reuse (a start-time mismatch) is NOT an
/// exit — the current occupant is live, so `ENOENT` stays loud.
#[test]
fn mem_enoent_on_a_reused_pid_stays_unavailable() {
    let pid = std::process::id();
    let view = crate::process::reused_process_view_for_test(ProcessViewId::for_test(86), pid)
        .expect("a reused view builds on the live process");
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "a start-time mismatch reads exited through the pin"
    );
    assert!(
        !crate::process::process_proven_exited(pid),
        "the current occupant is live"
    );
    assert!(
        !mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::ENOENT), None),
        "ENOENT on a reused pid stays loud"
    );
}

/// `ESRCH` from the mem open proves only that the leader's mm is
/// gone (the leader completed `exit_mm`); with a live member the
/// group can still run user code, so the refusal stays loud.
#[test]
fn mem_esrch_on_dead_leader_with_live_member_stays_unavailable() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::process_is_zombie(pid),
        "the leader really exited"
    );
    let worker = group.tids[0];
    assert!(
        std::fs::metadata(format!("/proc/{pid}/task/{worker}")).is_ok(),
        "the member is live"
    );
    let view = ProcessView::open(ProcessViewId::for_test(87), pid)
        .expect("a cold view opens through the live survivor");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "the pin proves the group alive"
    );
    assert!(
        view.retained_pin().pidfd().is_ok(),
        "a pidfd-backed pin, not the fallback"
    );
    assert!(
        !crate::process::whole_group_proven_exited(&view, None),
        "a live member keeps the group unproven"
    );
    assert!(
        !mem_open_exited_for_view(&view, pid, &std::io::Error::from_raw_os_error(libc::ESRCH), None),
        "ESRCH on a dead-leader/live-member group stays loud"
    );
    group.call_three();
}

#[cfg(any(target_env = "gnu", target_env = "uclibc"))]
type TracedPtraceRequest = libc::c_uint;
#[cfg(not(any(target_env = "gnu", target_env = "uclibc")))]
type TracedPtraceRequest = libc::c_int;

fn traced_wait_tid_within(
    tid: libc::pid_t,
    within: std::time::Duration,
    what: &str,
) -> libc::c_int {
    let deadline = std::time::Instant::now() + within;
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: a writable status word; `tid` is our traced task.
        let rc = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
        if rc == tid {
            return status;
        }
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            panic!("waitpid({tid}) for {what} failed: {error}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no wait status from {tid} for {what} within {within:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

fn traced_ptrace_op(request: TracedPtraceRequest, tid: libc::pid_t, data: usize) {
    // SAFETY: `tid` is stopped under our ptrace; `data` is valid
    // for the request (a flag word or a writable `c_ulong`).
    let rc = unsafe { libc::ptrace(request, tid, 0usize, data) };
    assert!(
        rc >= 0,
        "ptrace({request}, {tid}) failed: {}",
        std::io::Error::last_os_error()
    );
}

fn traced_wait_exit_event(tid: libc::pid_t, event: libc::c_int, what: &str) {
    let status = traced_wait_tid_within(tid, std::time::Duration::from_secs(10), what);
    assert!(
        libc::WIFSTOPPED(status)
            && libc::WSTOPSIG(status) == libc::SIGTRAP
            && (status >> 16) & 0xffff == event,
        "{what}: unexpected wait status {status:#x} from {tid}"
    );
}

const TRACED_MT_EXIT_SOURCE: &str = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static unsigned ready = 0;

static void *worker(void *arg) {
    int fd = *(int *)arg;
    if (pthread_mutex_lock(&gate)) _exit(10);
    ready++;
    if (pthread_cond_broadcast(&changed)) _exit(11);
    if (pthread_mutex_unlock(&gate)) _exit(12);
    char byte;
    if (read(fd, &byte, 1) != 1) _exit(13);
    syscall(SYS_exit, 0);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    static int fds[2];
    fds[0] = atoi(argv[1]);
    fds[1] = atoi(argv[2]);
    pthread_t t0, t1;
    if (pthread_create(&t0, NULL, worker, &fds[0])) return 3;
    if (pthread_create(&t1, NULL, worker, &fds[1])) return 4;
    if (pthread_mutex_lock(&gate)) return 5;
    while (ready != 2)
        if (pthread_cond_wait(&changed, &gate)) return 6;
    if (pthread_mutex_unlock(&gate)) return 7;
    if (write(STDOUT_FILENO, "R", 1) != 1) return 8;
    pthread_exit(NULL);
}
"#;

struct TracedFinalExitGuard {
    leader: libc::pid_t,
    tids: Vec<libc::pid_t>,
    child: Option<std::process::Child>,
    _temp: tempfile::TempDir,
}
impl Drop for TracedFinalExitGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        // SAFETY: signalling our own child's thread group.
        unsafe { libc::kill(self.leader, libc::SIGKILL) };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let leader = self.leader;
        for tid in self.tids.drain(..).chain(std::iter::once(leader)) {
            loop {
                let mut status: libc::c_int = 0;
                // SAFETY: a writable status word; reaping our tracee.
                let rc = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
                let exited = libc::WIFEXITED(status) || libc::WIFSIGNALED(status);
                if rc < 0 || (rc == tid && exited) || std::time::Instant::now() >= deadline {
                    break;
                }
                if rc == tid {
                    // SAFETY: `tid` is stopped under our ptrace.
                    unsafe { libc::ptrace(libc::PTRACE_CONT, tid, 0usize, 0usize) };
                    continue;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        while std::time::Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

/// Hold a traced 2-worker group in proven final exit: the leader is a
/// zombie, one worker is reaped, and the last worker is an unreaped
/// traced zombie, so the pidfd stays unready while the walk proves the
/// end. The returned view still reads same-generation, so a scan
/// reaches the mem decision instead of the generation-change refusal.
/// Every wait is bounded; the guard reaps on drop.
fn hold_traced_group_in_proven_final_exit(
    view_id: ProcessViewId,
) -> (ProcessView, u32, TracedFinalExitGuard) {
    use std::io::{Read as _, Write as _};
    use std::os::unix::io::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("mt-exit.c");
    let executable = dir.path().join("mt-exit");
    std::fs::write(&source, TRACED_MT_EXIT_SOURCE).unwrap();
    let built = std::process::Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-O1"])
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .status()
        .unwrap();
    assert!(built.success(), "fixture build failed: {built}");

    let (r0, mut w0) = std::io::pipe().unwrap();
    let (r1, mut w1) = std::io::pipe().unwrap();
    let (r0_raw, r1_raw) = (r0.as_raw_fd(), r1.as_raw_fd());
    let mut command = std::process::Command::new(&executable);
    command
        .args([r0_raw.to_string(), r1_raw.to_string()])
        .stdout(std::process::Stdio::piped());
    // SAFETY: only async-signal-safe prctl/fcntl/ptrace before exec.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0
                || libc::fcntl(r0_raw, libc::F_SETFD, 0) != 0
                || libc::fcntl(r1_raw, libc::F_SETFD, 0) != 0
                || libc::ptrace(libc::PTRACE_TRACEME, 0, 0usize, 0usize) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    drop((r0, r1));
    let leader = child.id() as libc::pid_t;
    let mut stdout = child.stdout.take().unwrap();
    let mut guard = TracedFinalExitGuard {
        leader,
        tids: Vec::new(),
        child: Some(child),
        _temp: dir,
    };

    let exec_stop = traced_wait_tid_within(leader, Duration::from_secs(10), "the exec stop");
    assert!(
        libc::WIFSTOPPED(exec_stop) && libc::WSTOPSIG(exec_stop) == libc::SIGTRAP,
        "exec stop {exec_stop:#x}"
    );
    traced_ptrace_op(
        libc::PTRACE_SETOPTIONS,
        leader,
        (libc::PTRACE_O_TRACECLONE | libc::PTRACE_O_TRACEEXIT | libc::PTRACE_O_EXITKILL) as usize,
    );
    traced_ptrace_op(libc::PTRACE_CONT, leader, 0);
    for _ in 0..2 {
        traced_wait_exit_event(leader, libc::PTRACE_EVENT_CLONE, "a worker clone");
        let mut new_tid: libc::c_ulong = 0;
        traced_ptrace_op(
            libc::PTRACE_GETEVENTMSG,
            leader,
            std::ptr::from_mut(&mut new_tid) as usize,
        );
        let tid = new_tid as libc::pid_t;
        guard.tids.push(tid);
        let stop = traced_wait_tid_within(tid, Duration::from_secs(10), "the worker start stop");
        assert!(
            libc::WIFSTOPPED(stop) && libc::WSTOPSIG(stop) == libc::SIGSTOP,
            "worker start {stop:#x}"
        );
        traced_ptrace_op(libc::PTRACE_CONT, tid, 0);
        traced_ptrace_op(libc::PTRACE_CONT, leader, 0);
    }
    let (tid0, tid1) = (guard.tids[0], guard.tids[1]);

    let mut poll = libc::pollfd {
        fd: stdout.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    assert_eq!(unsafe { libc::poll(&mut poll, 1, 10_000) }, 1, "ready byte");
    let mut ready = [0u8; 1];
    stdout.read_exact(&mut ready).unwrap();
    assert_eq!(ready, *b"R");

    // The scan view opens while the group is live; its pin retains
    // the pidfd and the leader birth across the exits below.
    let pid = leader as u32;
    let view = ProcessView::open(view_id, pid).expect("a view opens on the live traced group");
    assert!(view.retained_pin().pidfd().is_ok(), "a pidfd-backed pin");

    traced_wait_exit_event(leader, libc::PTRACE_EVENT_EXIT, "the leader exit");
    traced_ptrace_op(libc::PTRACE_CONT, leader, 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !crate::process::process_is_zombie(pid) {
        assert!(
            Instant::now() < deadline,
            "the leader never became a zombie"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    w0.write_all(&[1]).unwrap();
    traced_wait_exit_event(tid0, libc::PTRACE_EVENT_EXIT, "worker 0 exit");
    traced_ptrace_op(libc::PTRACE_CONT, tid0, 0);
    let status0 = traced_wait_tid_within(tid0, Duration::from_secs(10), "worker 0 reap");
    assert!(libc::WIFEXITED(status0), "worker 0 {status0:#x}");
    guard.tids.retain(|tid| *tid != tid0);

    // The last worker runs on to an unreaped traced zombie: past
    // user mode, still on the thread list, pidfd still unready.
    w1.write_all(&[1]).unwrap();
    traced_wait_exit_event(tid1, libc::PTRACE_EVENT_EXIT, "worker 1 exit");
    traced_ptrace_op(libc::PTRACE_CONT, tid1, 0);
    let stat = format!("/proc/{pid}/task/{tid1}/stat");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(&stat).unwrap_or_default();
        let state = text
            .rfind(')')
            .and_then(|end| text[end + 1..].split_whitespace().next())
            .unwrap_or("");
        if state == "Z" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "worker 1 never became a zombie: {text:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "an unreaped worker keeps the pidfd unready"
    );
    assert!(
        crate::process::whole_group_proven_exited(&view, None),
        "the /proc walk proves the final exit before the pidfd is ready"
    );
    assert!(
        view.still_the_same(),
        "the proven final exit still reads same-generation"
    );
    (view, pid, guard)
}
