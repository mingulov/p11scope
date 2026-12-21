
/// SoftHSM call-sequence workload. Usage:
/// `workload MODULE LEDGER_FILE ITERATIONS [SLEEP_SECS]`.
/// Dlopens the module and issues the scripted sequence (P2-8 call
/// pattern), writes one `LEDGER name=count ...` line, checks its own
/// hot counts, then sleeps `SLEEP_SECS` when given (the outliving
/// leaf) and exits 0 (3 on any call-count drift or setup failure).
const WORKLOAD_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef unsigned long ck_ulong_t;
typedef ck_ulong_t ck_rv_t;
typedef ck_ulong_t ck_slot_id_t;
typedef ck_ulong_t ck_mechanism_type_t;

typedef ck_rv_t (*c_initialize_t)(void *);
typedef ck_rv_t (*c_finalize_t)(void *);
typedef ck_rv_t (*c_get_info_t)(unsigned char *);
typedef ck_rv_t (*c_get_slot_list_t)(unsigned char, ck_slot_id_t *, ck_ulong_t *);
typedef ck_rv_t (*c_get_slot_info_t)(ck_slot_id_t, unsigned char *);
typedef ck_rv_t (*c_get_token_info_t)(ck_slot_id_t, unsigned char *);

static void *need_symbol(void *handle, const char *name)
{
    dlerror();
    void *symbol = dlsym(handle, name);
    const char *error = dlerror();
    if (error != NULL || symbol == NULL) {
        fprintf(stderr, "workload: missing %s\n", name);
        exit(3);
    }
    return symbol;
}

int main(int argc, char **argv)
{
    if (sizeof(unsigned long) != 8 || sizeof(void *) != 8) {
        fprintf(stderr, "workload: LP64 only\n");
        return 3;
    }
    if (argc < 4 || argc > 5) {
        fprintf(stderr, "usage: %s MODULE LEDGER_FILE ITERATIONS [SLEEP_SECS]\n", argv[0]);
        return 2;
    }
    const char *module = argv[1];
    const char *ledger_file = argv[2];
    long iterations = strtol(argv[3], NULL, 10);
    long sleep_secs = argc == 5 ? strtol(argv[4], NULL, 10) : 0;
    if (iterations < 1 || iterations > 1000 || sleep_secs < 0 || sleep_secs > 300) {
        fprintf(stderr, "workload: bad counts\n");
        return 2;
    }
    void *handle = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "workload: cannot open %s: %s\n", module, dlerror());
        return 3;
    }
    c_initialize_t c_initialize = need_symbol(handle, "C_Initialize");
    c_finalize_t c_finalize = need_symbol(handle, "C_Finalize");
    c_get_info_t c_get_info = need_symbol(handle, "C_GetInfo");
    c_get_slot_list_t c_get_slot_list = need_symbol(handle, "C_GetSlotList");
    c_get_slot_info_t c_get_slot_info = need_symbol(handle, "C_GetSlotInfo");
    c_get_token_info_t c_get_token_info = need_symbol(handle, "C_GetTokenInfo");
    ck_rv_t rv = c_initialize(NULL);
    if (rv != 0) {
        fprintf(stderr, "workload: C_Initialize failed: 0x%lx\n", rv);
        return 3;
    }
    unsigned char info[256];
    unsigned char slot_info[256];
    unsigned char token_info[512];
    ck_slot_id_t slots[64];
    long get_info = 0, get_slot_list = 0, get_slot_info = 0, get_token_info = 0;
    for (long i = 0; i < iterations; i++) {
        memset(info, 0, sizeof info);
        c_get_info(info);
        get_info++;
        ck_ulong_t count = 0;
        c_get_slot_list(0, NULL, &count);
        get_slot_list++;
        if (count > 64)
            count = 64;
        if (count > 0) {
            ck_ulong_t have = count;
            c_get_slot_list(0, slots, &have);
            get_slot_list++;
            if (have > count)
                have = count;
            for (ck_ulong_t s = 0; s < have; s++) {
                memset(slot_info, 0, sizeof slot_info);
                c_get_slot_info(slots[s], slot_info);
                get_slot_info++;
                memset(token_info, 0, sizeof token_info);
                c_get_token_info(slots[s], token_info);
                get_token_info++;
            }
        }
    }
    rv = c_finalize(NULL);
    if (rv != 0) {
        fprintf(stderr, "workload: C_Finalize failed: 0x%lx\n", rv);
        return 3;
    }
    FILE *ledger = fopen(ledger_file, "w");
    if (!ledger) {
        fprintf(stderr, "workload: cannot write ledger\n");
        return 3;
    }
    fprintf(ledger,
            "LEDGER C_Initialize=1 C_Finalize=1 C_GetInfo=%ld C_GetSlotList=%ld "
            "C_GetSlotInfo=%ld C_GetTokenInfo=%ld\n",
            get_info, get_slot_list, get_slot_info, get_token_info);
    fclose(ledger);
    if (get_info != iterations || get_slot_list < iterations) {
        fprintf(stderr, "workload: hot counts drifted\n");
        return 3;
    }
    if (sleep_secs > 0)
        sleep((unsigned)sleep_secs);
    return 0;
}
"#;

/// Twin-local short-lived workload: WORKLOAD_C with a millisecond
/// linger (`workload-ms MODULE LEDGER_FILE ITERATIONS [SLEEP_MS]`).
/// Same call pattern and ledger; the linger keeps the mapper alive
/// briefly after its calls so the observer can prove the file.
const TWIN_WORKLOAD_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef unsigned long ck_ulong_t;
typedef ck_ulong_t ck_rv_t;
typedef ck_ulong_t ck_slot_id_t;
typedef ck_ulong_t ck_mechanism_type_t;

typedef ck_rv_t (*c_initialize_t)(void *);
typedef ck_rv_t (*c_finalize_t)(void *);
typedef ck_rv_t (*c_get_info_t)(unsigned char *);
typedef ck_rv_t (*c_get_slot_list_t)(unsigned char, ck_slot_id_t *, ck_ulong_t *);
typedef ck_rv_t (*c_get_slot_info_t)(ck_slot_id_t, unsigned char *);
typedef ck_rv_t (*c_get_token_info_t)(ck_slot_id_t, unsigned char *);

/* Per-call CLOCK_MONOTONIC bounds, written after the LEDGER line as
   `CALL name start_ns end_ns` (exact accounting against the report's
   attach instants). */
struct call_time { const char *name; unsigned long long start, end; };
static struct call_time *calls;
static long ncalls, max_calls;

static unsigned long long mono_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (unsigned long long)now.tv_sec * 1000000000ULL + (unsigned long long)now.tv_nsec;
}

#define TIMED(label, expr) do { \
        unsigned long long t0_ = mono_ns(); \
        expr; \
        if (ncalls < max_calls) { \
            calls[ncalls].name = (label); calls[ncalls].start = t0_; \
            calls[ncalls].end = mono_ns(); ncalls++; \
        } \
    } while (0)

static void *need_symbol(void *handle, const char *name)
{
    dlerror();
    void *symbol = dlsym(handle, name);
    const char *error = dlerror();
    if (error != NULL || symbol == NULL) {
        fprintf(stderr, "workload: missing %s\n", name);
        exit(3);
    }
    return symbol;
}

int main(int argc, char **argv)
{
    if (sizeof(unsigned long) != 8 || sizeof(void *) != 8) {
        fprintf(stderr, "workload: LP64 only\n");
        return 3;
    }
    if (argc < 4 || argc > 5) {
        fprintf(stderr, "usage: %s MODULE LEDGER_FILE ITERATIONS [SLEEP_MS]\n", argv[0]);
        return 2;
    }
    const char *module = argv[1];
    const char *ledger_file = argv[2];
    long iterations = strtol(argv[3], NULL, 10);
    long sleep_ms = argc == 5 ? strtol(argv[4], NULL, 10) : 0;
    if (iterations < 1 || iterations > 1000 || sleep_ms < 0 || sleep_ms > 300000) {
        fprintf(stderr, "workload: bad counts\n");
        return 2;
    }
    max_calls = 2 + iterations * (3 + 2 * 64);
    calls = calloc((size_t)max_calls, sizeof *calls);
    if (calls == NULL) {
        fprintf(stderr, "workload: no memory for call times\n");
        return 3;
    }
    void *handle = dlopen(module, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "workload: cannot open %s: %s\n", module, dlerror());
        return 3;
    }
    c_initialize_t c_initialize = need_symbol(handle, "C_Initialize");
    c_finalize_t c_finalize = need_symbol(handle, "C_Finalize");
    c_get_info_t c_get_info = need_symbol(handle, "C_GetInfo");
    c_get_slot_list_t c_get_slot_list = need_symbol(handle, "C_GetSlotList");
    c_get_slot_info_t c_get_slot_info = need_symbol(handle, "C_GetSlotInfo");
    c_get_token_info_t c_get_token_info = need_symbol(handle, "C_GetTokenInfo");
    ck_rv_t rv;
    TIMED("C_Initialize", rv = c_initialize(NULL));
    if (rv != 0) {
        fprintf(stderr, "workload: C_Initialize failed: 0x%lx\n", rv);
        return 3;
    }
    unsigned char info[256];
    unsigned char slot_info[256];
    unsigned char token_info[512];
    ck_slot_id_t slots[64];
    long get_info = 0, get_slot_list = 0, get_slot_info = 0, get_token_info = 0;
    for (long i = 0; i < iterations; i++) {
        memset(info, 0, sizeof info);
        TIMED("C_GetInfo", c_get_info(info));
        get_info++;
        ck_ulong_t count = 0;
        TIMED("C_GetSlotList", c_get_slot_list(0, NULL, &count));
        get_slot_list++;
        if (count > 64)
            count = 64;
        if (count > 0) {
            ck_ulong_t have = count;
            TIMED("C_GetSlotList", c_get_slot_list(0, slots, &have));
            get_slot_list++;
            if (have > count)
                have = count;
            for (ck_ulong_t s = 0; s < have; s++) {
                memset(slot_info, 0, sizeof slot_info);
                TIMED("C_GetSlotInfo", c_get_slot_info(slots[s], slot_info));
                get_slot_info++;
                memset(token_info, 0, sizeof token_info);
                TIMED("C_GetTokenInfo", c_get_token_info(slots[s], token_info));
                get_token_info++;
            }
        }
    }
    TIMED("C_Finalize", rv = c_finalize(NULL));
    if (rv != 0) {
        fprintf(stderr, "workload: C_Finalize failed: 0x%lx\n", rv);
        return 3;
    }
    FILE *ledger = fopen(ledger_file, "w");
    if (!ledger) {
        fprintf(stderr, "workload: cannot write ledger\n");
        return 3;
    }
    fprintf(ledger,
            "LEDGER C_Initialize=1 C_Finalize=1 C_GetInfo=%ld C_GetSlotList=%ld "
            "C_GetSlotInfo=%ld C_GetTokenInfo=%ld\n",
            get_info, get_slot_list, get_slot_info, get_token_info);
    for (long c = 0; c < ncalls; c++)
        fprintf(ledger, "CALL %s %llu %llu\n", calls[c].name, calls[c].start, calls[c].end);
    fclose(ledger);
    if (get_info != iterations || get_slot_list < iterations) {
        fprintf(stderr, "workload: hot counts drifted\n");
        return 3;
    }
    if (sleep_ms > 0) {
        struct timespec req = { sleep_ms / 1000, (sleep_ms % 1000) * 1000000L };
        nanosleep(&req, NULL);
    }
    return 0;
}
"#;

/// Double-fork fixture. Usage:
/// `doublefork WORKLOAD MODULE LEDGER_FILE PID_FILE`.
/// The middle generation forks the leaf, records its pid, and exits
/// immediately, so the leaf reparents away from this tree and then
/// execs the workload (2 iterations). The direct child waits for the
/// middle, then for the LEDGER (the leaf's calls all happened), then
/// for the leaf pid to be gone, and exits 0. A PPID-walk follower
/// loses the reparented leaf; the run cgroup keeps it.
const DOUBLEFORK_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void wait_for_file(const char *path)
{
    struct timespec wait50ms = { 0, 50000000 };
    for (int i = 0; i < 1200; i++) {
        if (access(path, F_OK) == 0)
            return;
        nanosleep(&wait50ms, NULL);
    }
    fprintf(stderr, "doublefork: timed out waiting for %s\n", path);
    exit(3);
}

static void wait_pid_gone(pid_t pid)
{
    struct timespec wait50ms = { 0, 50000000 };
    for (int i = 0; i < 1200; i++) {
        if (kill(pid, 0) != 0 && errno == ESRCH)
            return;
        nanosleep(&wait50ms, NULL);
    }
    fprintf(stderr, "doublefork: leaf %d never exited\n", (int)pid);
    exit(3);
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: %s WORKLOAD MODULE LEDGER_FILE PID_FILE\n", argv[0]);
        return 2;
    }
    pid_t mid = fork();
    if (mid < 0) {
        perror("doublefork: fork middle");
        return 3;
    }
    if (mid > 0) {
        int status = 0;
        if (waitpid(mid, &status, 0) < 0) {
            perror("doublefork: wait middle");
            return 3;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "doublefork: middle failed\n");
            return 3;
        }
        wait_for_file(argv[3]);
        FILE *pidfile = fopen(argv[4], "r");
        if (!pidfile) {
            perror("doublefork: pid file");
            return 3;
        }
        long leaf = 0;
        if (fscanf(pidfile, "%ld", &leaf) != 1 || leaf <= 0) {
            fprintf(stderr, "doublefork: bad leaf pid\n");
            return 3;
        }
        fclose(pidfile);
        wait_pid_gone((pid_t)leaf);
        return 0;
    }
    pid_t leaf = fork();
    if (leaf < 0) {
        perror("doublefork: fork leaf");
        _exit(3);
    }
    if (leaf > 0) {
        FILE *pidfile = fopen(argv[4], "w");
        if (!pidfile) {
            perror("doublefork: pid file");
            _exit(3);
        }
        fprintf(pidfile, "%d\n", (int)leaf);
        fclose(pidfile);
        _exit(0);
    }
    execl(argv[1], argv[1], argv[2], argv[3], "2", (char *)NULL);
    perror("doublefork: exec workload");
    _exit(3);
}
"#;

/// Outliving-child fixture. Usage:
/// `outlive WORKLOAD MODULE LEDGER_FILE PID_FILE SLEEP_SECS`.
/// Forks the leaf, which execs the workload (3 iterations, then
/// sleeps); writes the leaf pid to `PID_FILE` for the cell's cleanup;
/// waits for the LEDGER (the leaf's calls all happened), then exits 0
/// at once — while the leaf still sleeps. The run ends with this
/// process's status; the leaf is handed back and disclosed.
const OUTLIVE_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static void wait_for_file(const char *path)
{
    struct timespec wait50ms = { 0, 50000000 };
    for (int i = 0; i < 1200; i++) {
        if (access(path, F_OK) == 0)
            return;
        nanosleep(&wait50ms, NULL);
    }
    fprintf(stderr, "outlive: timed out waiting for %s\n", path);
    exit(3);
}

int main(int argc, char **argv)
{
    if (argc != 6) {
        fprintf(stderr, "usage: %s WORKLOAD MODULE LEDGER_FILE PID_FILE SLEEP_SECS\n", argv[0]);
        return 2;
    }
    pid_t leaf = fork();
    if (leaf < 0) {
        perror("outlive: fork");
        return 3;
    }
    if (leaf > 0) {
        FILE *pidfile = fopen(argv[4], "w");
        if (!pidfile) {
            perror("outlive: pid file");
            return 3;
        }
        fprintf(pidfile, "%d\n", (int)leaf);
        fclose(pidfile);
        wait_for_file(argv[3]);
        return 0;
    }
    execl(argv[1], argv[1], argv[2], argv[3], "3", argv[5], (char *)NULL);
    perror("outlive: exec workload");
    _exit(3);
}
"#;

/// The cgroup v2 path of `pid` relative to the cgroup root, from
/// `/proc/<pid>/cgroup` (empty for the root cgroup).
fn cgroup_v2_relative(pid: u32) -> String {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .unwrap_or_else(|error| panic!("reading the cgroup of {pid}: {error}"));
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|path| path.trim_start_matches('/').to_string())
        .unwrap_or_else(|| panic!("no cgroup v2 line for {pid}: {text:?}"))
}

/// Waits (bounded) for a fixture's pid file and parses it.
fn wait_for_pid_file(path: &Path) -> i32 {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(pid) = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse::<i32>().ok())
            .filter(|pid| *pid > 0)
        {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "{} never named a pid",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Common `run` prefix: pre-armed SoftHSM, scan filter, JSON output.
fn run_prefix(module: &Path, out: &Path) -> Vec<String> {
    ["run"]
        .into_iter()
        .map(str::to_string)
        .chain(
            [
                "--module",
                module.to_str().expect("utf8 module"),
                "--prearm-module",
                module.to_str().expect("utf8 module"),
                "-o",
                out.to_str().expect("utf8 out"),
                "--",
            ]
            .into_iter()
            .map(str::to_string),
        )
        .collect()
}

/// Shell wrapper: `sh -c` runs the workload twice sequentially. The
/// shell never maps the provider, so every observed call is a
/// grandchild's; both grandchildren land ledger-exact. Both retire
/// between admission passes, so the verdict is honestly PARTIAL with
/// two descendant gaps and zero loss.
#[test]
#[ignore = "privileged: run-tree shell-wrapper cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_shell_wrapper_shows_grandchild_calls() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    open_cell_dir(dir.path());
    let (ledger1, ledger2) = (dir.path().join("l1"), dir.path().join("l2"));
    let (_outdir, out) = out_dir();
    // Drain settle: the shell holds the loop open two seconds after the
    // last grandchild so its exit record lands before the terminal drain
    // fixes its read position; without the settle the last exit strands
    // past it on some hosts (Fedora) and the gap counts via the
    // fail-closed sweep instead of the exit ledger.
    // `exec` keeps the direct-child PID: no new process, no new exit.
    let script = format!(
        "{} {} {} 3; {} {} {} 3; exec sleep 2",
        workload.display(),
        module.display(),
        ledger1.display(),
        workload.display(),
        module.display(),
        ledger2.display()
    );
    let mut args = run_prefix(&module, &out);
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    assert_honest_tree_gaps(&profile, 2);
    let want = sum_ledgers(&[ledger1, ledger2]);
    let sha = record_sha256(&profile, &module);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
}

/// Double fork: the middle generation exits before the reparented
/// leaf issues its calls. The leaf's ledger lands exact; the middle
/// and the leaf both retire between admission passes (the direct
/// child waits for both and exits last), so two descendant gaps stay.
#[test]
#[ignore = "privileged: run-tree double-fork cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_double_fork_shows_reparented_calls() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    let doublefork = build_c(dir.path(), "rt-doublefork", DOUBLEFORK_C);
    open_cell_dir(dir.path());
    let (ledger, pidfile) = (dir.path().join("l"), dir.path().join("leaf.pid"));
    let (_outdir, out) = out_dir();
    let mut args = run_prefix(&module, &out);
    for arg in [&doublefork, &workload] {
        args.push(arg.to_str().expect("utf8 arg").to_string());
    }
    args.push(module.to_str().expect("utf8 module").to_string());
    args.push(ledger.to_str().expect("utf8 ledger").to_string());
    args.push(pidfile.to_str().expect("utf8 pidfile").to_string());
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the fixture's status");
    let profile = read_profile(&out);
    assert_honest_tree_gaps(&profile, 2);
    let want = sum_ledgers(&[ledger]);
    let sha = record_sha256(&profile, &module);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
}

/// Outliving child: the direct child exits while its leaf still
/// sleeps. The run ends with the direct child's status, the leaf's
/// pre-exit calls land exact, and the handed-back leaf is disclosed
/// by the named gap (PARTIAL). The cell reaps the leaf afterwards:
/// nothing it started may outlive it.
#[test]
#[ignore = "privileged: run-tree outliving-child cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_outliving_child_is_disclosed() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload", WORKLOAD_C);
    let outlive = build_c(dir.path(), "rt-outlive", OUTLIVE_C);
    open_cell_dir(dir.path());
    let (ledger, pidfile) = (dir.path().join("l"), dir.path().join("leaf.pid"));
    let (_outdir, out) = out_dir();
    let mut args = run_prefix(&module, &out);
    for arg in [&outlive, &workload] {
        args.push(arg.to_str().expect("utf8 arg").to_string());
    }
    args.push(module.to_str().expect("utf8 module").to_string());
    args.push(ledger.to_str().expect("utf8 ledger").to_string());
    args.push(pidfile.to_str().expect("utf8 pidfile").to_string());
    args.push("60".to_string());
    let mut capture = spawn_run(&args, &conf);
    // Placement, from the outside while the command runs: the leaf's
    // cgroup is a `p11scope-run-*` directory directly under the
    // observer's own cgroup (the root only when the observer runs there).
    let observer_base = cgroup_v2_relative(capture.child.id());
    let leaf = wait_for_pid_file(&pidfile);
    let leaf_cgroup = PathBuf::from(cgroup_v2_relative(leaf as u32));
    let run_leaf = leaf_cgroup
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the leaf cgroup has a name")
        .to_string();
    assert!(
        run_leaf.starts_with("p11scope-run-"),
        "the leaf runs in the run cgroup: {}",
        leaf_cgroup.display()
    );
    assert_eq!(
        leaf_cgroup.parent(),
        Some(Path::new(&observer_base)),
        "the run cgroup is directly under the observer's cgroup {observer_base:?}"
    );
    let base_dir = Path::new("/sys/fs/cgroup").join(&observer_base);
    let listed = std::fs::read_dir(&base_dir)
        .expect("the observer cgroup lists")
        .flatten()
        .any(|entry| entry.file_name().to_str() == Some(&run_leaf) && entry.path().is_dir());
    assert!(
        listed,
        "{run_leaf} is a directory under {}",
        base_dir.display()
    );
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the direct child's status");
    // The leaf must still be alive: it proves the run ended first.
    let alive = unsafe { libc::kill(leaf, 0) } == 0;
    assert!(alive, "the leaf outlives the run");
    let profile = read_profile(&out);
    let want = sum_ledgers(&[ledger]);
    let sha = record_sha256(&profile, &module);
    assert_exact_counts(&function_calls(&profile, &sha), &want);
    assert_eq!(verdict(&profile), "PARTIAL", "{profile}");
    let labels: Vec<&str> = profile
        .get("cgroups")
        .and_then(|cgroups| cgroups.as_array())
        .expect("cgroups")
        .iter()
        .filter_map(|cgroup| cgroup.get("label").and_then(|label| label.as_str()))
        .collect();
    assert!(
        labels.contains(&run_leaf.as_str()),
        "the published label is the run cgroup's leaf {run_leaf}: {labels:?}"
    );
    let evidence = profile.get("evidence").expect("evidence");
    assert_eq!(
        evidence.get("run_tree_handed_back"),
        Some(&serde_json::Value::from(1)),
        "{profile}"
    );
    let skipped = evidence
        .get("skipped")
        .and_then(|skipped| skipped.as_array())
        .expect("evidence.skipped");
    assert!(
        skipped.iter().any(|entry| entry
            .get("name")
            .and_then(|name| name.as_str())
            .is_some_and(|name| name == "run process tree")
            && entry
                .get("reason")
                .and_then(|reason| reason.as_str())
                .is_some_and(|reason| reason
                    == "process-tree members were still present when the command exited; \
                        their calls after the run end are out of scope")),
        "the handed-back leaf is disclosed: {skipped:?}"
    );
    // Cleanup: nothing this cell started may outlive it.
    assert_eq!(
        unsafe { libc::kill(leaf, libc::SIGKILL) },
        0,
        "kill the leaf"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let gone = unsafe { libc::kill(leaf, 0) } != 0;
        if gone {
            break;
        }
        assert!(Instant::now() < deadline, "the leaf would not die");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Unprearmed short-lived descendants: 32 sequential grandchildren that
/// each dlopen SoftHSM, make a few calls, linger 150 ms and exit, with
/// NO `--module`/`--prearm-module` hint. The run owns the whole tree,
/// so the first live mapper must teach it the provider file: probes
/// attach by file identity and every later grandchild's calls land.
/// The run stops the first mapper at its first map of the provider and
/// holds it until the probes attach; if the hold ends unattached, its
/// earlier calls go unobserved only with the learned-provider-file
/// first-use row. Judged by exact accounting (owner ruling 2026-11-15):
/// every call after its function's first attach must land
/// (`assert_exact_first_use_accounting`), and calls before a first attach
/// require that row (PARTIAL also carries the descendant gaps). The
/// linger is load-bearing, not padding: at ~15 ms without it the debug
/// observer under test cannot complete a proof scan inside one lifetime,
/// so the cell would test build-profile speed instead of the fix; the
/// release-measured 50 ms operator shape and the smoke leg cover the
/// faster workers. Without the fix this cell sees 0 probes and 0.0
/// coverage (scan-only discovery never lands an attach for short-lived
/// mappers).
#[test]
#[ignore = "privileged: run-tree unprearmed shortlived cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_unprearmed_shortlived_descendants_reach_high_coverage() {
    const CHILDREN: u32 = 32;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut ledgers = Vec::new();
    let mut script = String::new();
    for i in 0..CHILDREN {
        let ledger = dir.path().join(format!("l{i}"));
        script.push_str(&format!(
            "{} {} {} 1 150; ",
            workload.display(),
            module.display(),
            ledger.display()
        ));
        ledgers.push(ledger);
    }
    // Drain settle (see the shell-wrapper cell): two seconds between the
    // last grandchild and loop end, same PID via `exec`.
    script.push_str("exec sleep 2");
    // No --module/--prearm-module: the run must learn the provider file
    // from its own short-lived descendants.
    let mut args = vec![
        "run".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    let probes = evidence
        .get("attached_probes")
        .and_then(|probes| probes.as_u64())
        .expect("attached_probes");
    assert!(probes > 0, "the run attached probes: {profile}");
    // Exact accounting: every call after its function's first attach
    // lands; the first mapper's earlier calls fall in the disclosed
    // first-use window.
    let early = assert_exact_first_use_accounting(&profile, &module, &ledgers);
    // The member-stop hook loads on every supported kernel (its own lib
    // cell runs on the host and in the vng guests), so here every first
    // mapper is held until its provider attaches: no call precedes a
    // first attach. A hook load refusal fails this cell, never passes it.
    assert_eq!(
        early, 0,
        "calls entered before their first attach with the member-stop hook armed: {profile}"
    );
    // The verdict stays PARTIAL: members that retired before admission
    // stay counted gaps (checked below).
    assert_eq!(verdict(&profile), "PARTIAL", "{profile}");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert!(
        learned >= 1,
        "the run staged the learned provider file: {profile}"
    );
    let gaps = evidence
        .get("pid_descendant_gaps")
        .and_then(|gaps| gaps.as_u64())
        .expect("pid_descendant_gaps");
    assert!(
        gaps > 0,
        "members that retired before admission stay counted: {profile}"
    );
}

/// Pins the hold cell's mechanism and verdict shape on an already
/// exact-accounted profile: the first-map stop held a mapper until
/// attach (a fast attach that merely beat every mapper would leave it
/// zero), the verdict stays PARTIAL, and the learned file plus the
/// retired-member gaps stay counted. Each pin panics naming itself.
fn assert_hold_cell_pins(profile: &serde_json::Value) {
    let evidence = profile.get("evidence").expect("evidence");
    // The hold did it: at least the first mapper resumed attached.
    let held = evidence
        .get("member_stop_attached")
        .and_then(|held| held.as_u64())
        .expect("member_stop_attached");
    assert!(
        held >= 1,
        "the first-map stop held a mapper until attach: {profile}"
    );
    // The verdict stays PARTIAL: members that retired before admission
    // stay counted gaps (checked below).
    assert_eq!(verdict(profile), "PARTIAL", "{profile}");
    let learned = evidence
        .get("learned_staged_files")
        .and_then(|learned| learned.as_u64())
        .expect("learned_staged_files");
    assert!(
        learned >= 1,
        "the run staged the learned provider file: {profile}"
    );
    let gaps = evidence
        .get("pid_descendant_gaps")
        .and_then(|gaps| gaps.as_u64())
        .expect("pid_descendant_gaps");
    assert!(
        gaps > 0,
        "members that retired before admission stay counted: {profile}"
    );
}

/// Unprearmed short-lived descendants under `--pause never`: 32 sequential
/// grandchildren (each 1 iteration, 150 ms linger, the auto-pause twin's
/// shape) with NO prearm hint. The pause policy governs the owned child
/// only: run-tree descendants still stop at their first map of an
/// uncleared executable file until its provider attaches, so no call
/// enters before its first attach even though nothing is paused. Judged
/// by exact accounting (owner ruling 2026-11-15) plus the zero-early
/// pin: `member_stop_attached` proves the hold did it (a fast attach
/// that merely beat every mapper would leave it zero), and a hook load
/// refusal fails this cell, never passes it. The verdict stays PARTIAL:
/// members that retired before admission stay counted gaps (checked
/// below), exactly as in the auto-pause twin.
#[test]
#[ignore = "privileged: run-tree unprearmed shortlived never-pause hold cell (root BPF capture, runtime SoftHSM workload + token)"]
fn privileged_run_tree_unprearmed_shortlived_never_pause_holds_first_mappers() {
    const CHILDREN: u32 = 32;
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_c(dir.path(), "rt-workload-ms", TWIN_WORKLOAD_C);
    open_cell_dir(dir.path());
    let (_outdir, out) = out_dir();
    let mut ledgers = Vec::new();
    let mut script = String::new();
    for i in 0..CHILDREN {
        let ledger = dir.path().join(format!("l{i}"));
        script.push_str(&format!(
            "{} {} {} 1 150; ",
            workload.display(),
            module.display(),
            ledger.display()
        ));
        ledgers.push(ledger);
    }
    // Drain settle (see the shell-wrapper cell): two seconds between the
    // last grandchild and loop end, same PID via `exec`.
    script.push_str("exec sleep 2");
    // No --module/--prearm-module: the run must learn the provider file
    // from its own short-lived descendants. `--pause never` leaves the
    // owned shell unpaused; the first-map stop still holds the mappers.
    let mut args = vec![
        "run".to_string(),
        "--pause".to_string(),
        "never".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
    ];
    args.extend(["sh".to_string(), "-c".to_string(), script]);
    let mut capture = spawn_run(&args, &conf);
    let status = capture.wait_expect("run");
    assert!(status.success(), "run exits with the shell's status");
    let profile = read_profile(&out);
    let evidence = profile.get("evidence").expect("evidence");
    let probes = evidence
        .get("attached_probes")
        .and_then(|probes| probes.as_u64())
        .expect("attached_probes");
    assert!(probes > 0, "the run attached probes: {profile}");
    // Exact accounting: every call after its function's first attach
    // lands; the return counts the calls that entered before one.
    let early = assert_exact_first_use_accounting(&profile, &module, &ledgers);
    assert_eq!(
        early, 0,
        "calls entered before their first attach with the first-map stop armed: {profile}"
    );
    assert_hold_cell_pins(&profile);
}
