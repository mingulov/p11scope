
    /// Kills and reaps the traced group with bounded waits, so a failed
    /// assertion never leaves traced zombies that block the leader's reap.
    struct TracedGroup {
        leader: libc::pid_t,
        tids: Vec<libc::pid_t>,
        child: Option<std::process::Child>,
    }
    impl Drop for TracedGroup {
        fn drop(&mut self) {
            let Some(mut child) = self.child.take() else {
                return;
            };
            // SAFETY: signalling our own child's thread group.
            unsafe { libc::kill(self.leader, libc::SIGKILL) };
            let deadline = Instant::now() + Duration::from_secs(10);
            // Workers first: a traced zombie worker keeps the leader
            // unreapable until its tracer reaps it.
            let leader = self.leader;
            for tid in self.tids.drain(..).chain(std::iter::once(leader)) {
                loop {
                    let mut status: libc::c_int = 0;
                    // SAFETY: a writable status word; reaping our tracee.
                    let rc =
                        unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
                    let exited = libc::WIFEXITED(status) || libc::WIFSIGNALED(status);
                    if rc < 0 || (rc == tid && exited) || Instant::now() >= deadline {
                        break;
                    }
                    if rc == tid {
                        // A stop reported while dying: let it go on.
                        // SAFETY: `tid` is stopped under our ptrace.
                        unsafe { libc::ptrace(libc::PTRACE_CONT, tid, 0usize, 0usize) };
                        continue;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            while Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn traced_exit_walk(step: &std::sync::Mutex<&'static str>) {
        use std::io::Write as _;
        use std::os::unix::process::CommandExt as _;
        let at = |name: &'static str| *step.lock().unwrap() = name;

        at("build the fixture");
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("mt-exit.c");
        let executable = dir.path().join("mt-exit");
        std::fs::write(&source, MT_EXIT_SOURCE).unwrap();
        let built = std::process::Command::new("cc")
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-O1"])
            .arg(&source)
            .arg("-o")
            .arg(&executable)
            .status()
            .unwrap();
        assert!(built.success(), "fixture build failed: {built}");

        at("spawn the traced child");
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
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        drop((r0, r1));
        let leader = child.id() as libc::pid_t;
        let mut stdout = child.stdout.take().unwrap();
        let mut group = TracedGroup {
            leader,
            tids: Vec::new(),
            child: Some(child),
        };

        at("exec stop");
        let exec_stop = wait_tid_within(leader, Duration::from_secs(10), "the exec stop");
        assert!(
            libc::WIFSTOPPED(exec_stop) && libc::WSTOPSIG(exec_stop) == libc::SIGTRAP,
            "exec stop {exec_stop:#x}"
        );
        ptrace_op(
            libc::PTRACE_SETOPTIONS,
            leader,
            (libc::PTRACE_O_TRACECLONE | libc::PTRACE_O_TRACEEXIT | libc::PTRACE_O_EXITKILL)
                as usize,
        );
        ptrace_op(libc::PTRACE_CONT, leader, 0);
        for _ in 0..2 {
            at("worker clone");
            wait_exit_event(leader, libc::PTRACE_EVENT_CLONE, "a worker clone");
            let mut new_tid: libc::c_ulong = 0;
            ptrace_op(
                libc::PTRACE_GETEVENTMSG,
                leader,
                std::ptr::from_mut(&mut new_tid) as usize,
            );
            let tid = new_tid as libc::pid_t;
            group.tids.push(tid);
            at("worker start stop");
            let stop = wait_tid_within(tid, Duration::from_secs(10), "the worker start stop");
            assert!(
                libc::WIFSTOPPED(stop) && libc::WSTOPSIG(stop) == libc::SIGSTOP,
                "worker start {stop:#x}"
            );
            ptrace_op(libc::PTRACE_CONT, tid, 0);
            ptrace_op(libc::PTRACE_CONT, leader, 0);
        }
        let (tid0, tid1) = (group.tids[0], group.tids[1]);

        at("workers ready");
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

        at("leader exit");
        wait_exit_event(leader, libc::PTRACE_EVENT_EXIT, "the leader exit");
        ptrace_op(libc::PTRACE_CONT, leader, 0);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !crate::look(leader as u32).gone() {
            assert!(
                Instant::now() < deadline,
                "the leader never became a zombie"
            );
            std::thread::sleep(Duration::from_millis(1));
        }

        at("proof with two live workers");
        let pin = PidPin::open(leader as u32).unwrap();
        assert!(pin.pidfd().is_ok(), "the proof needs a pidfd pin");
        assert_eq!(pin.original_exited(), Ok(false));
        assert!(
            !matches!(pin.life_within(&mut LeaderExitReadBudget::for_test(512)), Life::Ended(_)),
            "two live workers keep the zombie-leader group live"
        );

        at("first worker exit");
        w0.write_all(&[1]).unwrap();
        wait_exit_event(tid0, libc::PTRACE_EVENT_EXIT, "worker 0 exit");
        ptrace_op(libc::PTRACE_CONT, tid0, 0);
        let status0 = wait_tid_within(tid0, Duration::from_secs(10), "worker 0 reap");
        assert!(libc::WIFEXITED(status0), "worker 0 {status0:#x}");
        group.tids.retain(|tid| *tid != tid0);
        at("proof with one live worker");
        assert_eq!(pin.original_exited(), Ok(false));
        assert!(
            !matches!(pin.life_within(&mut LeaderExitReadBudget::for_test(512)), Life::Ended(_)),
            "one live worker keeps the group live"
        );

        // A thread stopped at its exit event has not yet set
        // `PF_EXITING` (the kernel reports the event first), so it is not
        // proof; once it runs on, an unreaped traced worker stays a
        // zombie on the group's thread list, keeping the pidfd unready.
        at("last worker held at its exit event");
        w1.write_all(&[1]).unwrap();
        wait_exit_event(tid1, libc::PTRACE_EVENT_EXIT, "worker 1 exit");
        assert_eq!(pin.original_exited(), Ok(false));
        assert!(
            !matches!(pin.life_within(&mut LeaderExitReadBudget::for_test(512)), Life::Ended(_)),
            "a worker stopped before PF_EXITING is not past user mode"
        );
        at("last worker an unreaped zombie");
        ptrace_op(libc::PTRACE_CONT, tid1, 0);
        let stat = format!("/proc/{leader}/task/{tid1}/stat");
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
            pin.original_exited(),
            Ok(false),
            "an unreaped worker keeps the pidfd unready"
        );
        at("proof with every thread past user mode");
        assert!(
            matches!(pin.life_within(&mut LeaderExitReadBudget::for_test(512)), Life::Ended(_)),
            "the /proc walk proves the final exit before the pidfd is ready"
        );

        at("group reap");
        let status1 = wait_tid_within(tid1, Duration::from_secs(10), "worker 1 reap");
        assert!(libc::WIFEXITED(status1), "worker 1 {status1:#x}");
        group.tids.clear();
        let mut child = group.child.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the leader was never reapable");
            std::thread::sleep(Duration::from_millis(1));
        };
        assert!(status.success(), "{status}");
        assert_eq!(pin.original_exited(), Ok(true));
    }

    const MT_EXIT_SOURCE: &str = r#"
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
