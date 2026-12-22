/// Parse and validate a `children`-file body: every field must be a
/// positive pid. Pure, so malformed input has deterministic unit tests.
/// (The kernel always writes positive tgids; these clauses fail closed
/// on anything else rather than trusting the text. A negative pid must
/// never reach `kill`, where it would address a process group.)
fn parse_sh_children_list(text: &str, pid: u32) -> Result<Vec<i32>, String> {
    let grandchildren: Vec<i32> = text
        .split_whitespace()
        .map(|field| {
            field
                .parse::<i32>()
                .map_err(|_| format!("sh member {pid} has an unparsable child {field:?}"))
        })
        .collect::<Result<_, _>>()?;
    if grandchildren.iter().all(|grandchild| *grandchild > 0) {
        Ok(grandchildren)
    } else {
        Err(format!(
            "sh member {pid} has a non-pid child {grandchildren:?}"
        ))
    }
}
/// Pids listed in a shell member's `children` file: the live sleep
/// grandchild. Fails loudly when the list is unreadable or unparsable —
/// an unknown grandchild set must never silently pass as empty.
/// (Pid reuse cannot intervene: the grandchild is a `sleep 600` that
/// cannot exit on its own in the microseconds between this read and the
/// SIGKILL below; ESRCH on the kill itself is ignored.)
fn sh_wrapped_sleep_grandchildren(pid: u32) -> Result<Vec<i32>, String> {
    let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .map_err(|error| format!("sh member {pid} children unreadable: {error}"))?;
    parse_sh_children_list(&children, pid)
}
/// SIGKILL every pid in `grandchildren`, ignoring delivery errors: the
/// `close` path verifies death afterwards, the `Drop` path is already
/// best-effort.
fn kill_sh_sleep_grandchildren(grandchildren: &[i32]) {
    for pid in grandchildren {
        // SAFETY: SIGKILL to a just-listed own-descendant pid.
        unsafe {
            libc::kill(*pid, libc::SIGKILL);
        }
    }
}
/// The construction-time recorded set, filtered to pids that still are
/// the same process (start time matches): a reused pid shows a
/// different start (or no start) and is skipped, never signalled.
/// Fresh lists skip this check (listed microseconds ago, same
/// no-reuse argument); records may be minutes old.
fn verified_recorded_sh_sleep_grandchildren(recorded: &[(i32, u64)]) -> Vec<i32> {
    recorded
        .iter()
        .filter(|(pid, start)| {
            crate::process::process_start_time(*pid as u32).is_ok_and(|now| now == *start)
        })
        .map(|(pid, _)| *pid)
        .collect()
}
/// An `sh -c "sleep 600"` fixture member that reaps its whole tree.
/// Spawning returns only after the sleep grandchild exists (so the shell
/// is exec'd and settled, and pre-scan maps reads are stable); `close`
/// SIGKILLs shell and grandchild and verifies both gone, loudly; `Drop`
/// repeats best-effort so a mid-test panic cannot strand a 600 s
/// orphan visible to system-wide enumerations. The grandchild set is
/// recorded at construction with start times: both `close` and `Drop`
/// kill the union of the fresh list and the verified record, because a
/// zombie shell lists empty while its reparented sleep lives on.
struct ShWrappedSleep {
    pid: u32,
    child: Option<std::process::Child>,
    grandchildren: Vec<(i32, u64)>,
}
impl ShWrappedSleep {
    fn spawn() -> Self {
        Self::spawn_inner(None)
    }

    fn spawn_preloaded(provider: &std::path::Path) -> Self {
        Self::spawn_inner(Some(provider))
    }

    fn spawn_inner(preload: Option<&std::path::Path>) -> Self {
        let mut command = std::process::Command::new("sh");
        match preload {
            None => {
                command.args(["-c", "sleep 600"]);
            }
            Some(provider) => {
                command
                    .args(["-c", "LD_PRELOAD= sleep 600"])
                    .env("LD_PRELOAD", provider);
            }
        }
        let child = command.die_with_parent().spawn().expect("spawn shell");
        // Custody FIRST: the guard exists (and `Drop` is armed) before
        // any fallible proof runs, so a proof panic unwinds through
        // cleanup instead of stranding the tree.
        let mut this = Self {
            pid: child.id(),
            child: Some(child),
            grandchildren: Vec::new(),
        };
        this.prove_tree();
        this
    }

    /// Prove the wrapped tree settled and record it: waits for the
    /// sleep grandchild, then records the OBSERVED list (no second read
    /// that could race a shell exit). Panics loudly; safe on a
    /// constructed guard because `Drop` owns cleanup on unwind.
    fn prove_tree(&mut self) {
        let observed = wait_sh_wrapped_sleep_spawned(self.pid);
        let grands = parse_sh_children_list(&observed, self.pid)
            .expect("ShWrappedSleep prove records its grandchild");
        // Stamp each recorded pid: the union kill below verifies
        // identity before signalling, so a recycled pid is skipped.
        self.grandchildren = grands
            .into_iter()
            .map(|pid| {
                let start = crate::process::process_start_time(pid as u32)
                    .expect("ShWrappedSleep prove stamps its grandchild");
                (pid, start)
            })
            .collect();
    }

    /// Wrap an arbitrary child for error-path tests: no recorded
    /// grandchild set (the tests below supply the failure).
    fn from_child_for_test(child: std::process::Child) -> Self {
        let pid = child.id();
        Self {
            pid,
            child: Some(child),
            grandchildren: Vec::new(),
        }
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn close(mut self) {
        // Fail-closed order: list and kill while the child is still in
        // the guard, so a panic here unwinds through `Drop` (which owns
        // cleanup) instead of stranding a moved-out shell+grandchild.
        let grandchildren = sh_wrapped_sleep_grandchildren(self.pid)
            .expect("ShWrappedSleep close lists its grandchild");
        self.child
            .as_mut()
            .expect("ShWrappedSleep closed twice")
            .kill()
            .expect("kill wrapped shell");
        kill_sh_sleep_grandchildren(&grandchildren);
        // Union with the verified record: a zombie shell lists empty
        // while its reparented sleep lives on.
        let recorded = verified_recorded_sh_sleep_grandchildren(&self.grandchildren);
        kill_sh_sleep_grandchildren(&recorded);
        let mut child = self.child.take().expect("ShWrappedSleep closed twice");
        child.wait().expect("reap wrapped shell");
        // SIGKILL lands asynchronously and init reaps on its own
        // schedule: poll for disappearance, then fail loudly on a
        // survivor (never silently orphan it).
        for pid in grandchildren.into_iter().chain(recorded) {
            let mut gone = false;
            for _ in 0..500 {
                if crate::process::process_proven_exited(pid as u32) {
                    gone = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            assert!(
                gone,
                "ShWrappedSleep close orphaned its sleep grandchild {pid}"
            );
        }
    }
}

impl Drop for ShWrappedSleep {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            // Union of the fresh list and the verified record: a zombie
            // shell lists successfully but empty while its reparented
            // sleep lives on, so the fresh list alone strands it.
            let recorded = verified_recorded_sh_sleep_grandchildren(&self.grandchildren);
            match sh_wrapped_sleep_grandchildren(self.pid) {
                Ok(grandchildren) => kill_sh_sleep_grandchildren(&grandchildren),
                Err(reason) => {
                    eprintln!("ShWrappedSleep drop cannot list grandchildren: {reason}");
                }
            }
            kill_sh_sleep_grandchildren(&recorded);
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The grandchild lister fails closed: a childless sleeper lists empty
/// (no phantom kills), an unreadable list is an error (never silent
/// empty), and the guard's loud `close` pins its exact statements in
/// the order needle below.
#[test]
fn sh_wrapped_sleep_grandchildren_list_fails_closed() {
    let plain = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let listed = sh_wrapped_sleep_grandchildren(plain.pid());
    assert_eq!(listed, Ok(Vec::new()), "a childless sleeper lists empty");
    plain.close();
    // `u32::MAX` exceeds every pid_max: deterministically unreadable,
    // with no pid-reuse window at all.
    let missing = sh_wrapped_sleep_grandchildren(u32::MAX);
    assert!(
        missing.is_err(),
        "an unreadable children list must fail closed, got {missing:?}"
    );
}

/// The children-list parser accepts exactly positive pids: empty is
/// empty (no phantom kills), digits parse, and malformed or
/// non-positive fields fail — each clause below has a deletion mutant
/// in the sweep (M14a/M14b).
#[test]
fn sh_children_list_parse_rejects_malformed_and_non_positive() {
    assert_eq!(parse_sh_children_list("", 7), Ok(Vec::new()));
    assert_eq!(parse_sh_children_list("123 456\n", 7), Ok(vec![123, 456]));
    assert!(parse_sh_children_list("12x", 7).is_err());
    assert!(parse_sh_children_list("123 abc", 7).is_err());
    assert!(parse_sh_children_list("0", 7).is_err());
    assert!(parse_sh_children_list("-5", 7).is_err());
    assert!(parse_sh_children_list("123 -5", 7).is_err());
}

/// Construction records the live grandchild set: the `Drop` fallback
/// below never fires on an empty record for a normally built guard.
#[test]
fn sh_wrapped_sleep_spawn_records_a_live_grandchild() {
    let guard = ShWrappedSleep::spawn();
    assert!(
        !guard.grandchildren.is_empty(),
        "construction records the live grandchild"
    );
    guard.close();
}

/// `close` on an unlistable shell fails loudly with the named reason,
/// and the unwind-time `Drop` still reaps the real child: custody is
/// never lost on the error path. `u32::MAX` makes the list path
/// deterministically unreadable with no pid-reuse window.
#[test]
fn sh_wrapped_sleep_close_fails_closed_on_unreadable_children() {
    let mut guard = ShWrappedSleep::from_child_for_test(
        std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .expect("spawn shell stand-in"),
    );
    let pid = guard.pid;
    guard.pid = u32::MAX;
    let loud = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| guard.close()));
    let error = loud.expect_err("close must fail loudly on an unreadable grandchild list");
    let message = error.downcast_ref::<String>().map_or("", String::as_str);
    assert!(
        message.contains("lists its grandchild"),
        "named failure reason, got {message:?}"
    );
    assert!(
        crate::process::process_proven_exited(pid),
        "the error path still reaps the shell"
    );
}

/// The recorded-set filter keeps live same-start pids and skips
/// everything else: unknown pids, wrong starts, and unborn maxima
/// never reach a signal.
#[test]
fn sh_wrapped_sleep_recorded_filter_verifies_identity() {
    let live = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = live.pid() as i32;
    let start = crate::process::process_start_time(pid as u32).expect("probe has a start time");
    assert_eq!(
        verified_recorded_sh_sleep_grandchildren(&[(pid, start)]),
        vec![pid],
        "a live same-start pid is kept"
    );
    assert_eq!(
        verified_recorded_sh_sleep_grandchildren(&[(pid, start.wrapping_add(1))]),
        Vec::<i32>::new(),
        "a wrong start time is skipped, never signalled"
    );
    assert_eq!(
        verified_recorded_sh_sleep_grandchildren(&[(i32::MAX, 0)]),
        Vec::<i32>::new(),
        "an unborn pid is skipped"
    );
    live.close();
}

/// `Drop` on an unlistable shell neither panics nor strands: it runs
/// the recorded-set fallback and reaps the shell. The `i32::MAX`
/// record fails verification, so the union line executes with no
/// observable side effect.
#[test]
fn sh_wrapped_sleep_drop_covers_an_unlistable_shell() {
    let mut guard = ShWrappedSleep::from_child_for_test(
        std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .expect("spawn shell stand-in"),
    );
    let pid = guard.pid;
    guard.pid = u32::MAX;
    guard.grandchildren = vec![(i32::MAX, 0)];
    drop(guard);
    assert!(
        crate::process::process_proven_exited(pid),
        "drop still reaps an unlistable shell"
    );
}

/// Wait until `pid` is a zombie (bounded, loud): the caller killed
/// without reaping and needs the zombie shape proven, not assumed.
fn wait_for_zombie_state(pid: u32) {
    for _ in 0..500 {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        if stat.split_whitespace().nth(2) == Some("Z") {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    panic!("pid {pid} never became a zombie");
}

/// Poll until `pid` is gone (bounded, loud): SIGKILL and init's reap
/// land asynchronously.
fn wait_for_pid_gone(pid: u32, what: &str) {
    for _ in 0..500 {
        if crate::process::process_proven_exited(pid) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    panic!("pid {pid} ({what}) never disappeared");
}

/// Dead-shell twin (`Drop`): kill only the shell without reaping it.
/// Its `children` stays readable-but-empty while the reparented sleep
/// lives, so only the verified-recorded union kills the grandchild.
#[test]
fn sh_wrapped_sleep_drop_kills_recorded_sleep_of_zombie_shell() {
    let guard = ShWrappedSleep::spawn();
    let shell = guard.pid;
    assert_eq!(
        guard.grandchildren.len(),
        1,
        "construction records exactly the one sleep grandchild"
    );
    let (grand, _) = guard.grandchildren[0];
    // SAFETY: SIGKILL to our own live shell; the guard still owns it.
    unsafe {
        libc::kill(shell as libc::pid_t, libc::SIGKILL);
    }
    wait_for_zombie_state(shell);
    assert_eq!(
        sh_wrapped_sleep_grandchildren(shell),
        Ok(Vec::new()),
        "a zombie shell lists readable-but-empty"
    );
    drop(guard);
    wait_for_pid_gone(grand as u32, "recorded sleep grandchild");
}

/// Dead-shell twin (`close`): same zombie-shell shape through the
/// loud path — the union kill plus the disappearance proof.
#[test]
fn sh_wrapped_sleep_close_kills_recorded_sleep_of_zombie_shell() {
    let guard = ShWrappedSleep::spawn();
    let shell = guard.pid;
    let (grand, _) = guard.grandchildren[0];
    // SAFETY: SIGKILL to our own live shell; the guard still owns it.
    unsafe {
        libc::kill(shell as libc::pid_t, libc::SIGKILL);
    }
    wait_for_zombie_state(shell);
    guard.close();
    wait_for_pid_gone(grand as u32, "recorded sleep grandchild");
}

/// Error-path twin: a tree-proof failure on a constructed guard still
/// cleans up — no leftover shell. An `sh` blocked in `read` never
/// forks, so the 500-try bound trips deterministically (5 s nominal).
#[test]
fn sh_wrapped_sleep_failed_proof_leaves_no_process() {
    let mut guard = ShWrappedSleep::from_child_for_test(
        std::process::Command::new("sh")
            .args(["-c", "read line"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn non-forking shell"),
    );
    let pid = guard.pid;
    let loud = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| guard.prove_tree()));
    assert!(loud.is_err(), "a never-forking shell must fail the proof");
    drop(guard);
    assert!(
        crate::process::process_proven_exited(pid),
        "a failed proof still cleans up its shell"
    );
}

/// A long-lived direct-sleeper fixture child with panic-safe cleanup.
/// Constructors arm parent-death; `close` kills/reaps loudly; `Drop`
/// repeats best-effort so a mid-test panic (including a loud readiness
/// panic before any manual cleanup) cannot strand a 600 s sleep visible
/// to system-wide enumerations.
pub(crate) struct ParkedSleep {
    pid: u32,
    child: Option<std::process::Child>,
}

impl ParkedSleep {
    /// Spawn `command` (the caller sets program and args), arm
    /// parent-death, and prove the child parked before returning.
    /// Readiness and cleanup custody arrive together: no scan can run
    /// on an unproven child, and no panic path can leak it.
    pub(crate) fn spawn_parked(command: &mut std::process::Command) -> Self {
        // Custody first: prove on the constructed guard so a park panic
        // unwinds through `Drop`.
        let this = Self::spawn_unparked(command);
        this.prove_parked();
        this
    }

    /// Prove the child parked. Safe on a constructed guard: a panic
    /// unwinds through `Drop`, which owns cleanup.
    fn prove_parked(&self) {
        wait_sleep_child_parked(self.pid);
    }

    /// Spawn `command` with parent-death armed but prove nothing: the
    /// test proves readiness itself (settle, exec-row, or handshake)
    /// before first consumption. Cleanup custody is still immediate.
    fn spawn_unparked(command: &mut std::process::Command) -> Self {
        let child = command.die_with_parent().spawn().expect("spawn sleeper");
        let pid = child.id();
        Self {
            pid,
            child: Some(child),
        }
    }

    /// Take cleanup custody of an already-proven live child.
    fn adopt_proven(child: std::process::Child) -> Self {
        let pid = child.id();
        Self {
            pid,
            child: Some(child),
        }
    }

    /// Relinquish the child to another owner (explicit custody transfer
    /// for pre-existing wrapper guards); the guard itself is forgotten
    /// without running `Drop`, so exactly one owner cleans up.
    fn into_inner(mut self) -> std::process::Child {
        let child = self
            .child
            .take()
            .expect("ParkedSleep has no child to relinquish");
        std::mem::forget(self);
        child
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// Reach the inner child for fixture-specific I/O (a release write,
    /// a deliberate mid-test signal); custody stays with the guard.
    fn inner_mut(&mut self) -> &mut std::process::Child {
        self.child.as_mut().expect("ParkedSleep used after close")
    }

    fn close(mut self) {
        // Fail-closed order (mirrors `ShWrappedSleep::close`): kill
        // while the child is still in the guard, take only to wait, so
        // a kill failure unwinds through `Drop` with custody intact.
        self.child
            .as_mut()
            .expect("ParkedSleep closed twice")
            .kill()
            .expect("kill parked sleeper");
        let mut child = self.child.take().expect("ParkedSleep closed twice");
        child.wait().expect("reap parked sleeper");
    }
}

impl Drop for ParkedSleep {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// `spawn_parked` returns a parked child and `close` reaps it: after
/// `close` the pid is provably gone.
#[test]
fn parked_sleep_spawns_parked_and_closes_loudly() {
    let sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = sleeper.pid();
    assert!(
        !crate::process::process_proven_exited(pid),
        "a just-spawned sleeper is alive"
    );
    sleeper.close();
    assert!(
        crate::process::process_proven_exited(pid),
        "close reaps the sleeper"
    );
}

/// Dropping the guard kills a live child even when it never parked and
/// even when custody arrived through `adopt_proven`.
#[test]
fn parked_sleep_drop_kills_without_a_close() {
    let first = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let first_pid = first.pid();
    drop(first);
    assert!(
        crate::process::process_proven_exited(first_pid),
        "drop kills an unparked sleeper"
    );
    let adoptee = ParkedSleep::adopt_proven(
        std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .expect("spawn adoptee"),
    );
    let second_pid = adoptee.pid();
    drop(adoptee);
    assert!(
        crate::process::process_proven_exited(second_pid),
        "drop kills an adopted sleeper"
    );
}

/// Error-path twin: a proof failure on a constructed guard still
/// cleans up — no leftover pid. An `sh` blocked in `read` never parks,
/// so the spin bound trips deterministically (10 s nominal).
#[test]
fn parked_sleep_failed_proof_leaves_no_process() {
    let guard = ParkedSleep::spawn_unparked(
        std::process::Command::new("sh")
            .args(["-c", "read line"])
            .stdin(std::process::Stdio::piped()),
    );
    let pid = guard.pid();
    let loud = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| guard.prove_parked()));
    assert!(loud.is_err(), "a never-parking child must fail the proof");
    drop(guard);
    assert!(
        crate::process::process_proven_exited(pid),
        "a failed proof still cleans up its child"
    );
}

/// `spawn_unparked` has no fallible step after `spawn`: a spawn failure
/// is loud and creates no process, so there is no pid to strand.
#[test]
fn parked_sleep_unparked_spawn_failure_creates_no_process() {
    let loud = std::panic::catch_unwind(|| {
        ParkedSleep::spawn_unparked(&mut std::process::Command::new("/nonexistent-sleeper-xyz"));
    });
    assert!(loud.is_err(), "spawn failure is loud");
}

/// `close` on an already-reaped child fails loudly (kill answers
/// ESRCH) without hanging: the unwind-time `Drop` finds the child
/// still inside and its kill/wait no-op cleanly. The reap bypasses the
/// handle (`Child` caches exit status, so a handle reap would make
/// `kill` succeed).
#[test]
fn parked_sleep_close_on_reaped_child_fails_loud_without_hang() {
    let raw = std::process::Command::new("true").spawn().unwrap();
    let pid = raw.id();
    let mut status = 0;
    // SAFETY: blocking reap of our own just-exited child.
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t,
        "the probe child reaps behind its handle"
    );
    let guard = ParkedSleep::adopt_proven(raw);
    let loud = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| guard.close()));
    let error = loud.expect_err("close on a reaped child must fail loudly");
    let message = error.downcast_ref::<String>().map_or("", String::as_str);
    assert!(
        message.contains("kill parked sleeper"),
        "named failure reason, got {message:?}"
    );
}

/// `into_inner` hands a live child to the next owner exactly once:
/// the forgotten guard cleans nothing, and the receiver owns cleanup.
/// The receiver is an RAII owner in the same expression as the
/// release, so even an assertion panic below cannot strand the child.
#[test]
fn parked_sleep_into_inner_transfers_custody_once() {
    let guard = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = guard.pid();
    let mut receiver = SystemScopeChildGuard::new(guard.into_inner());
    assert!(
        !crate::process::process_proven_exited(pid),
        "relinquished child stays alive under its new owner"
    );
    receiver.reap().expect("receiver reaps");
    assert!(
        crate::process::process_proven_exited(pid),
        "receiver owns cleanup"
    );
}

/// Load-bearing language guarantee behind custody-first constructors:
/// a fully built local drops when a later statement panics, so proving
/// on the constructed guard cannot leak on unwind.
#[test]
fn unwind_drops_a_constructed_guard_before_proof() {
    struct Probe(std::rc::Rc<std::cell::Cell<bool>>);
    impl Drop for Probe {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let dropped = std::rc::Rc::new(std::cell::Cell::new(false));
    let loud = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _probe = Probe(dropped.clone());
        panic!("injected proof failure");
    }));
    assert!(loud.is_err(), "the injected failure panics");
    assert!(dropped.get(), "unwind drops constructed locals");
}

/// Readiness for `sh -c` wrapped sleepers past a preload-presence poll:
/// the poll proves one mapping, not a settled member — the loader may
/// still be mapping the rest when it passes. The shell forks its sleep
/// only past its own startup (loader included), so a live grandchild
/// proves the member's maps final. (Do not park the shell pid itself:
/// it `wait()`s, never `nanosleep`s.)
/// Wait for the shell's first live grandchild and return the observed
/// non-empty `children` text, so the caller records exactly what the
/// wait saw instead of re-reading (which could race a shell exit).
fn wait_sh_wrapped_sleep_spawned(pid: u32) -> String {
    for _ in 0..500 {
        if let Ok(children) = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
            && !children.trim().is_empty()
        {
            return children;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("sh member {pid} never spawned its sleep");
}

/// RAII guard for the forced-consult thread-local in these twins:
/// sets true on creation, false on drop, so a panicking test never
/// pollutes the worker thread for the next test.
struct ForcePreopenConsultGuard;
impl ForcePreopenConsultGuard {
    fn new() -> Self {
        crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(true));
        Self
    }
}
impl Drop for ForcePreopenConsultGuard {
    fn drop(&mut self) {
        crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(false));
    }
}

/// A hit can only skip a negative, never authorize: a stored entry
/// whose facts export a hooked name still re-proves through the full
/// path instead of skipping. The member preloads a hook-bearing
/// provider; the test seeds a hook-bearing hit for it (providers never
/// store, so the seed simulates a stored provider-facts entry) and the
/// repeat still re-opens it while other mappings reuse. Deleting the
/// hit-time hook check would skip the provider (zero re-opens).
#[test]
fn owned_tree_watch_repeat_with_hook_bearing_hit_still_reproves() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let provider = dir.path().join("hook-provider.so");
    build_fixture_so_with_bootstrap(&provider, "HOOK-0001");
    // The guard returns only after the sleep grandchild exists, so the
    // shell is exec'd and settled before the preload poll below.
    let sleeper = ShWrappedSleep::spawn_preloaded(provider.as_path());
    let mut preloaded = false;
    for _ in 0..100 {
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", sleeper.pid()))
            .expect("read sleeper maps");
        if maps.lines().any(|line| line.contains("hook-provider.so")) {
            preloaded = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        preloaded,
        "the sleeper maps the hook-bearing provider (non-vacuous preload)"
    );
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n", sleeper.pid()),
    )
    .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(std::process::id());
    engine.owned_watch.owned_watch_run_budget_ns = u64::MAX;
    let _force = ForcePreopenConsultGuard::new();
    let first = 1_000u64;
    let count_first = std::rc::Rc::new(std::cell::Cell::new(0u32));
    {
        let count_first = count_first.clone();
        crate::discovery::identity::provider_metadata_read_test::observe(
            move |_| count_first.set(count_first.get() + 1),
            || engine.owned_tree_watch(Some(first)),
        );
    }
    assert!(
        count_first.get() > 4,
        "the first visit reads provider metadata (non-vacuous): {}",
        count_first.get()
    );
    // Seed a hook-bearing hit for the provider's key: the maps identity
    // from its mapping line plus the target pin, under the current
    // namespace (the member shares it).
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", sleeper.pid()))
        .expect("read member maps for provider key");
    let mut provider_key = None;
    for line in maps.lines() {
        if line.contains("hook-provider.so") {
            let mut parts = line.split_whitespace();
            let _range = parts.next().expect("maps range");
            let _perms = parts.next().expect("maps perms");
            let _offset = parts.next().expect("maps offset");
            let dev = parts.next().expect("maps device");
            let inode: u64 = parts
                .next()
                .expect("maps inode")
                .parse()
                .expect("inode parses");
            let mut dev_parts = dev.split(':');
            let major =
                u64::from_str_radix(dev_parts.next().expect("major"), 16).expect("major parses");
            let minor =
                u64::from_str_radix(dev_parts.next().expect("minor"), 16).expect("minor parses");
            let target = std::fs::metadata(&provider).expect("stat provider");
            let ns_meta = std::fs::metadata("/proc/self/ns/mnt").expect("stat observer mount ns");
            let key = crate::discovery::scan::PreopenFileKey::for_target(
                crate::process::MountNamespaceId {
                    device: ns_meta.dev(),
                    inode: ns_meta.ino(),
                },
                scopekit_procfs::maps::Device { major, minor },
                inode,
                &target,
            );
            provider_key = Some(key);
            break;
        }
    }
    let provider_key = provider_key.expect("the provider mapping names a key");
    let hook_facts = crate::discovery::scan::ElfExportFacts {
        abi: scopekit_elf::ElfAbi::Lp64,
        exports: vec![("C_GetFunctionList".to_string(), 0x100)],
        definition_exports: Vec::new(),
        getter_present: false,
        witness_fault: false,
        excluded_anchor_ranges: Vec::new(),
        plain: crate::discovery::scan::Plain::No,
        read_ns: crate::attach::monotonic_ns().expect("monotonic clock reads"),
    };
    let stored_ns = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert!(
        engine.budget.note_preopen_facts(
            provider_key,
            crate::discovery::scan::PreopenEntry {
                facts: hook_facts,
                stored_ns,
            },
        ),
        "the hook-bearing seed stores"
    );
    let count_second = std::rc::Rc::new(std::cell::Cell::new(0u32));
    {
        let count_second = count_second.clone();
        crate::discovery::identity::provider_metadata_read_test::observe(
            move |_| count_second.set(count_second.get() + 1),
            || engine.owned_tree_watch(Some(first + OWNED_WATCH_SCAN_MIN_NS)),
        );
    }
    assert!(
        engine.budget.preopen_hits_for_test() > 0,
        "the repeat hits (including the seeded provider entry)"
    );
    assert!(
        count_second.get() > 0,
        "the hook-bearing hit falls through and re-opens (not skipped): {}",
        count_second.get()
    );
    assert!(
        count_second.get() < count_first.get(),
        "only the provider re-opens (other mappings reuse): first={} second={}",
        count_first.get(),
        count_second.get()
    );
    sleeper.close();
}

/// Foreign mount namespaces never consult even when forced: the
/// member runs in a fresh user plus mount namespace (unprivileged
/// `unshare`), so every group skips and the repeat serves zero hits.
/// Forcing the namespace check true would hit on the repeat.
#[test]
fn owned_tree_watch_repeat_in_foreign_mount_ns_skips_consult() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let sleeper = ParkedSleep::spawn_parked(std::process::Command::new("unshare").args([
        "-U",
        "-m",
        "--propagation",
        "unchanged",
        "sleep",
        "600",
    ]));

    // `unshare` without `--fork` execs in place: the member pid ends up
    // a parked `sleep`, so the parked proof covers it.

    let observer_ns = std::fs::read_link("/proc/self/ns/mnt").expect("read observer mount ns");
    let member_ns = std::fs::read_link(format!("/proc/{}/ns/mnt", sleeper.pid()))
        .expect("read member mount ns");
    assert_ne!(
        observer_ns, member_ns,
        "the member runs in a foreign mount namespace (non-vacuous)"
    );
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n", sleeper.pid()),
    )
    .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(std::process::id());
    engine.owned_watch.owned_watch_run_budget_ns = u64::MAX;
    let _force = ForcePreopenConsultGuard::new();
    let first = 1_000u64;
    engine.owned_tree_watch(Some(first));
    let scans_after_first: u32 = engine
        .owned_watch.owned_watch_unproven
        .values()
        .map(|entry| entry.scans)
        .sum();
    assert_eq!(scans_after_first, 1, "one visit after the first run");
    engine.owned_tree_watch(Some(first + OWNED_WATCH_SCAN_MIN_NS));
    let scans_after_second: u32 = engine
        .owned_watch.owned_watch_unproven
        .values()
        .map(|entry| entry.scans)
        .sum();
    assert_eq!(
        scans_after_second, 2,
        "the rotation still visits the foreign-ns member"
    );
    assert_eq!(
        engine.budget.preopen_hits_for_test(),
        0,
        "foreign-namespace groups never hit (all skip)"
    );
    sleeper.close();
}
