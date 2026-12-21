
const READY_LINE: &str = "p11scope: capturing:";
const TIMEOUT: Duration = Duration::from_secs(60);
const ITERS: u32 = 5;

/// Probe SoftHSM (Debian then Fedora paths); panic loudly when absent —
/// these cells need the real provider, never a skip.
fn softhsm_path() -> PathBuf {
    for candidate in [
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return path;
        }
    }
    panic!("SoftHSM not installed (probed Debian and Fedora paths)");
}

/// Which provider file a positive cell drives.
enum ModuleSource {
    /// The shared system SoftHSM path (pid/cgroup positives and the
    /// shared-provider twin, unchanged).
    Shared,
    /// A unique provider copy (the `--system` exact-count cells: no
    /// ambient process maps that inode, so ambient same-inode mappings
    /// cannot enter the ground truth).
    Isolated,
}

/// Brand-new provider file for the isolated `--system` cells
/// (learned-cell precedent): a copy at a cell-private path with a
/// per-copy trailing nonce, so inode and sha256 are unique to the cell
/// and counts for its sha can only come from the cell's workload. The
/// counter (plus pid) keeps the sha strictly unique per copy even
/// under parallel test execution, where the pid alone repeats within
/// one process.
fn unique_provider_copy(dir: &Path) -> PathBuf {
    static COPY_NONCE: AtomicU64 = AtomicU64::new(0);
    let copy = dir.join(format!("libisolated-{}-p28.so", std::process::id()));
    std::fs::copy(softhsm_path(), &copy).expect("copy provider");
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&copy)
            .expect("open copy for append");
        let mut trailer = [0u8; 256];
        let nonce = COPY_NONCE.fetch_add(1, Ordering::Relaxed);
        trailer[..8].copy_from_slice(&nonce.to_le_bytes());
        trailer[8..12].copy_from_slice(&std::process::id().to_le_bytes());
        file.write_all(&trailer).expect("append unseen bytes");
    }
    copy
}

/// Private token dir + config + one initialized token (bench-overhead
/// precedent); returns the config path. The caller exports it as
/// `SOFTHSM2_CONF` for the workload child only.
fn init_token(dir: &Path) -> PathBuf {
    let tokens = dir.join("tokens");
    std::fs::create_dir_all(&tokens).expect("token dir");
    let conf = dir.join("softhsm2.conf");
    std::fs::write(
        &conf,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\nslots.mechanisms = ALL\nlibrary.reset_on_fork = false\n",
            tokens.display()
        ),
    )
    .expect("token conf");
    let status = Command::new("softhsm2-util")
        .args([
            "--init-token",
            "--free",
            "--label",
            "p28",
            "--so-pin",
            "1234",
            "--pin",
            "1234",
        ])
        .env("SOFTHSM2_CONF", &conf)
        .status()
        .expect("spawn softhsm2-util");
    assert!(status.success(), "init one token");
    conf
}

/// GO-gated SoftHSM workload. Usage:
/// `workload MODULE GO_FILE LEDGER_FILE ITERATIONS [HOLD]`.
/// Prints `WAITING pid=N`, blocks until `GO_FILE` appears, then dlopens
/// the module and issues the scripted sequence (counter-softhsm-workload
/// pattern), writing one `LEDGER name=count ...` line to the ledger file
/// and stdout. With `HOLD`, sleeps 300 s afterwards (twin); otherwise
/// exits 0 (3 on any call-count drift or setup failure).
const WORKLOAD_C: &str = r#"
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
typedef ck_rv_t (*c_get_mechanism_list_t)(ck_slot_id_t, ck_mechanism_type_t *, ck_ulong_t *);
typedef ck_rv_t (*c_get_mechanism_info_t)(ck_slot_id_t, ck_mechanism_type_t, unsigned char *);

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
    if (argc < 5 || argc > 6) {
        fprintf(stderr, "usage: %s MODULE GO_FILE LEDGER_FILE ITERATIONS [HOLD]\n", argv[0]);
        return 2;
    }
    const char *module = argv[1];
    const char *go_file = argv[2];
    const char *ledger_file = argv[3];
    long iterations = strtol(argv[4], NULL, 10);
    int hold = argc == 6 && strcmp(argv[5], "HOLD") == 0;
    if (iterations < 1 || iterations > 1000) {
        fprintf(stderr, "workload: bad iteration count\n");
        return 2;
    }
    printf("WAITING pid=%d\n", (int)getpid());
    fflush(stdout);
    {
        struct timespec wait5ms = { 0, 5000000 };
        while (access(go_file, F_OK) != 0)
            nanosleep(&wait5ms, NULL);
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
    c_get_mechanism_list_t c_get_mechanism_list = need_symbol(handle, "C_GetMechanismList");
    c_get_mechanism_info_t c_get_mechanism_info = need_symbol(handle, "C_GetMechanismInfo");
    ck_rv_t rv = c_initialize(NULL);
    if (rv != 0) {
        fprintf(stderr, "workload: C_Initialize failed: 0x%lx\n", rv);
        return 3;
    }
    unsigned char info[256];
    unsigned char slot_info[256];
    unsigned char token_info[512];
    unsigned char mechanism_info[256];
    ck_slot_id_t slots[64];
    ck_mechanism_type_t mechanisms[256];
    long get_info = 0, get_slot_list = 0, get_slot_info = 0, get_token_info = 0;
    long get_mechanism_list = 0, get_mechanism_info = 0;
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
            if (have == 0) {
                fprintf(stderr, "workload: slot list changed\n");
                return 3;
            }
            for (ck_ulong_t s = 0; s < have; s++) {
                memset(slot_info, 0, sizeof slot_info);
                c_get_slot_info(slots[s], slot_info);
                get_slot_info++;
                memset(token_info, 0, sizeof token_info);
                c_get_token_info(slots[s], token_info);
                get_token_info++;
                ck_ulong_t mechanisms_count = 0;
                c_get_mechanism_list(slots[s], NULL, &mechanisms_count);
                get_mechanism_list++;
                if (mechanisms_count > 256)
                    mechanisms_count = 256;
                if (mechanisms_count > 0) {
                    ck_ulong_t got = mechanisms_count;
                    c_get_mechanism_list(slots[s], mechanisms, &got);
                    get_mechanism_list++;
                    if (got > mechanisms_count)
                        got = mechanisms_count;
                    if (got == 0) {
                        fprintf(stderr, "workload: mechanism list changed\n");
                        return 3;
                    }
                    if (got > 0) {
                        memset(mechanism_info, 0, sizeof mechanism_info);
                        c_get_mechanism_info(slots[s], mechanisms[0], mechanism_info);
                        get_mechanism_info++;
                    }
                }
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
            "C_GetSlotInfo=%ld C_GetTokenInfo=%ld C_GetMechanismList=%ld "
            "C_GetMechanismInfo=%ld\n",
            get_info, get_slot_list, get_slot_info, get_token_info,
            get_mechanism_list, get_mechanism_info);
    fclose(ledger);
    printf("LEDGER C_Initialize=1 C_Finalize=1 C_GetInfo=%ld C_GetSlotList=%ld "
           "C_GetSlotInfo=%ld C_GetTokenInfo=%ld C_GetMechanismList=%ld "
           "C_GetMechanismInfo=%ld\n",
           get_info, get_slot_list, get_slot_info, get_token_info,
           get_mechanism_list, get_mechanism_info);
    fflush(stdout);
    if (get_info != iterations || get_slot_list < iterations) {
        fprintf(stderr, "workload: hot counts drifted\n");
        return 3;
    }
    if (hold)
        sleep(300);
    return 0;
}
"#;

/// Compiles the workload with the system compiler.
fn build_workload(dir: &Path) -> PathBuf {
    let src = dir.join("p28-workload.c");
    std::fs::write(&src, WORKLOAD_C).expect("write workload source");
    let out = dir.join("p28-workload");
    let compile = Command::new("gcc")
        .args(["-O2", "-o"])
        .arg(&out)
        .arg(&src)
        .arg("-ldl")
        .output()
        .expect("execute gcc for the workload");
    assert!(
        compile.status.success(),
        "workload compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    out
}

/// Minimal steady provider stub for the fixture-stability twins: one
/// slot, one mechanism, every fill matching its count.
const STABLE_STUB_C: &str = r#"
#include <stddef.h>
typedef unsigned long ck_ulong_t;
typedef ck_ulong_t ck_rv_t;
typedef ck_ulong_t ck_slot_id_t;
typedef ck_ulong_t ck_mechanism_type_t;
ck_rv_t C_Initialize(void *p) { (void)p; return 0; }
ck_rv_t C_Finalize(void *p) { (void)p; return 0; }
ck_rv_t C_GetInfo(unsigned char *info) { (void)info; return 0; }
ck_rv_t C_GetSlotList(unsigned char token, ck_slot_id_t *slots, ck_ulong_t *count) {
    (void)token;
    if (slots == NULL) { *count = 1; return 0; }
    if (*count > 0) { slots[0] = 1; *count = 1; }
    return 0;
}
ck_rv_t C_GetSlotInfo(ck_slot_id_t slot, unsigned char *info) { (void)slot; (void)info; return 0; }
ck_rv_t C_GetTokenInfo(ck_slot_id_t slot, unsigned char *info) { (void)slot; (void)info; return 0; }
ck_rv_t C_GetMechanismList(ck_slot_id_t slot, ck_mechanism_type_t *mechs, ck_ulong_t *count) {
    (void)slot;
    if (mechs == NULL) { *count = 1; return 0; }
    if (*count > 0) { mechs[0] = 0; *count = 1; }
    return 0;
}
ck_rv_t C_GetMechanismInfo(ck_slot_id_t slot, ck_mechanism_type_t mech, unsigned char *info) {
    (void)slot; (void)mech; (void)info; return 0;
}
"#;

/// Mechanism-drift stub: the count query reports one mechanism but the
/// fill returns zero, so a second mechanism-list attempt yields no
/// mechanism info.
const DRIFT_MECH_STUB_C: &str = r#"
#include <stddef.h>
typedef unsigned long ck_ulong_t;
typedef ck_ulong_t ck_rv_t;
typedef ck_ulong_t ck_slot_id_t;
typedef ck_ulong_t ck_mechanism_type_t;
ck_rv_t C_Initialize(void *p) { (void)p; return 0; }
ck_rv_t C_Finalize(void *p) { (void)p; return 0; }
ck_rv_t C_GetInfo(unsigned char *info) { (void)info; return 0; }
ck_rv_t C_GetSlotList(unsigned char token, ck_slot_id_t *slots, ck_ulong_t *count) {
    (void)token;
    if (slots == NULL) { *count = 1; return 0; }
    if (*count > 0) { slots[0] = 1; *count = 1; }
    return 0;
}
ck_rv_t C_GetSlotInfo(ck_slot_id_t slot, unsigned char *info) { (void)slot; (void)info; return 0; }
ck_rv_t C_GetTokenInfo(ck_slot_id_t slot, unsigned char *info) { (void)slot; (void)info; return 0; }
ck_rv_t C_GetMechanismList(ck_slot_id_t slot, ck_mechanism_type_t *mechs, ck_ulong_t *count) {
    (void)slot;
    if (mechs == NULL) { *count = 1; return 0; }
    *count = 0;
    return 0;
}
ck_rv_t C_GetMechanismInfo(ck_slot_id_t slot, ck_mechanism_type_t mech, unsigned char *info) {
    (void)slot; (void)mech; (void)info; return 0;
}
"#;

/// Slot-drift stub: the count query reports one slot but the fill
/// returns zero, so a second slot-list attempt yields no listed slot.
const DRIFT_SLOT_STUB_C: &str = r#"
#include <stddef.h>
typedef unsigned long ck_ulong_t;
typedef ck_ulong_t ck_rv_t;
typedef ck_ulong_t ck_slot_id_t;
typedef ck_ulong_t ck_mechanism_type_t;
ck_rv_t C_Initialize(void *p) { (void)p; return 0; }
ck_rv_t C_Finalize(void *p) { (void)p; return 0; }
ck_rv_t C_GetInfo(unsigned char *info) { (void)info; return 0; }
ck_rv_t C_GetSlotList(unsigned char token, ck_slot_id_t *slots, ck_ulong_t *count) {
    (void)token;
    if (slots == NULL) { *count = 1; return 0; }
    *count = 0;
    return 0;
}
ck_rv_t C_GetSlotInfo(ck_slot_id_t slot, unsigned char *info) { (void)slot; (void)info; return 0; }
ck_rv_t C_GetTokenInfo(ck_slot_id_t slot, unsigned char *info) { (void)slot; (void)info; return 0; }
ck_rv_t C_GetMechanismList(ck_slot_id_t slot, ck_mechanism_type_t *mechs, ck_ulong_t *count) {
    (void)slot;
    if (mechs == NULL) { *count = 1; return 0; }
    if (*count > 0) { mechs[0] = 0; *count = 1; }
    return 0;
}
ck_rv_t C_GetMechanismInfo(ck_slot_id_t slot, ck_mechanism_type_t mech, unsigned char *info) {
    (void)slot; (void)mech; (void)info; return 0;
}
"#;

/// Compiles a stub provider with the system compiler.
fn build_stub(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    std::fs::write(&src, source).expect("write stub source");
    let out = dir.join(format!("{name}.so"));
    let compile = Command::new("gcc")
        .args(["-O2", "-shared", "-fPIC", "-o"])
        .arg(&out)
        .arg(&src)
        .output()
        .expect("execute gcc for the stub");
    assert!(
        compile.status.success(),
        "stub compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    out
}

/// A child with a poll-bounded line reader on one piped stream and
/// kill-on-drop (never hangs, only fails loudly).
struct GuardedChild {
    child: Child,
    fd: std::os::fd::OwnedFd,
    buf: Vec<u8>,
}

impl GuardedChild {
    fn new(child: Child, stream: impl std::os::unix::io::IntoRawFd) -> Self {
        use std::os::unix::io::FromRawFd as _;
        let raw = stream.into_raw_fd();
        // SAFETY: flag juggling on our own pipe end.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        assert!(flags >= 0, "getfl child stream");
        assert_eq!(
            unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0,
            "nonblock child stream"
        );
        // SAFETY: sole owner of the converted fd.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        Self {
            child,
            fd,
            buf: Vec::new(),
        }
    }

    /// Next full line before the deadline; panics on timeout or EOF.
    fn next_line(&mut self, what: &str) -> String {
        let deadline = Instant::now() + TIMEOUT;
        let mut byte = [0u8; 1];
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                let line = self.buf.drain(..=pos).collect::<Vec<_>>();
                return String::from_utf8(line).expect("child speaks UTF-8");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll on our own pipe end.
            let ready = unsafe { libc::poll(&mut pfd, 1, remaining.as_millis() as i32) };
            assert!(ready > 0, "{what} silent for {}s", TIMEOUT.as_secs());
            if pfd.revents & libc::POLLIN != 0 {
                // SAFETY: single-byte read into a stack slot.
                let got = unsafe { libc::read(self.fd.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
                if got == 0 {
                    panic!("{what}: EOF (child status: {:?})", self.try_wait());
                }
                if got < 0 {
                    assert_eq!(
                        std::io::Error::last_os_error().kind(),
                        std::io::ErrorKind::WouldBlock,
                        "{what} read"
                    );
                    continue;
                }
                self.buf.push(byte[0]);
            } else {
                panic!("{what}: pipe hung up");
            }
        }
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().expect("try_wait")
    }

    fn wait_expect(&mut self, what: &str) -> std::process::ExitStatus {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.try_wait() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "{what} would not exit within {}s",
                TIMEOUT.as_secs()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for GuardedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Parses one `LEDGER name=count ...` line into per-function counts.
/// A repeated counter name is refused before map insertion: last-wins
/// would collapse a conflicting duplicate into healthy counts.
fn parse_ledger(line: &str) -> BTreeMap<String, u64> {
    let body = line
        .strip_prefix("LEDGER ")
        .unwrap_or_else(|| panic!("not a ledger line: {line:?}"));
    let mut counts = BTreeMap::new();
    for pair in body.split_whitespace() {
        let (name, count) = pair
            .split_once('=')
            .unwrap_or_else(|| panic!("bad ledger pair: {pair:?}"));
        let count = count.parse::<u64>().expect("ledger count");
        if counts.insert(name.to_string(), count).is_some() {
            panic!("duplicate ledger counter: {name:?} in {line:?}");
        }
    }
    counts
}

/// A cell cgroup (created for the `--cgroup` cell; removed on drop).
struct CellCgroup {
    path: PathBuf,
}

impl CellCgroup {
    fn create(name: &str) -> Self {
        let path = PathBuf::from("/sys/fs/cgroup").join(name);
        std::fs::create_dir(&path).expect("create cell cgroup");
        Self { path }
    }

    fn place(&self, pid: u32) {
        std::fs::write(self.path.join("cgroup.procs"), pid.to_string())
            .expect("place workload in cgroup");
    }
}

impl Drop for CellCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.path);
    }
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_p11scope"))
}

/// Spawns the workload (GO absent unless `go_ready`), waits for its
/// `WAITING` line, and returns the guarded child plus its pid.
fn spawn_workload(
    workload: &Path,
    module: &Path,
    go: &Path,
    ledger: &Path,
    conf: &Path,
    hold: bool,
    go_ready: bool,
) -> (GuardedChild, u32) {
    if go_ready {
        std::fs::write(go, b"go\n").expect("pre-create GO");
    }
    let mut command = Command::new(workload);
    command
        .arg(module)
        .arg(go)
        .arg(ledger)
        .arg(ITERS.to_string());
    if hold {
        command.arg("HOLD");
    }
    command
        .env("SOFTHSM2_CONF", conf)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = command.spawn().expect("spawn workload");
    let pid = child.id();
    let stdout = child.stdout.take().expect("workload stdout");
    let mut guarded = GuardedChild::new(child, stdout);
    let waiting = guarded.next_line("workload WAITING");
    assert!(
        waiting.starts_with("WAITING pid="),
        "workload waits: {waiting:?}"
    );
    (guarded, pid)
}

/// Runs the workload against a stub provider with GO pre-created and
/// returns its exit status plus the ledger path (for the steady
/// control to validate; drift refusals emit no ledger).
fn run_workload_against_stub(
    workload: &Path,
    stub: &Path,
    dir: &Path,
) -> (std::process::ExitStatus, PathBuf) {
    let go = dir.join("stub-go");
    let ledger = dir.join("stub-ledger.txt");
    let conf = dir.join("stub.conf");
    std::fs::write(&conf, "").expect("dummy stub conf");
    let (mut child, _pid) = spawn_workload(workload, stub, &go, &ledger, &conf, false, true);
    let status = child.wait_expect("stub workload exit");
    (status, ledger)
}

/// Spawns a capture with stderr piped; returns the guarded child.
fn spawn_capture(args: &[String]) -> GuardedChild {
    let mut child = Command::new(bin())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn capture");
    let stderr = child.stderr.take().expect("capture stderr");
    GuardedChild::new(child, stderr)
}

/// Drains capture stderr until the ready line.
fn wait_ready(capture: &mut GuardedChild) {
    loop {
        let line = capture.next_line("capture ready");
        if line.contains(READY_LINE) {
            return;
        }
    }
}

/// Reads the LEDGER file (written by the workload on completion) and
/// validates its known eight-counter shape: every exact cell inherits
/// the guard, so silence or impossible counts fail here instead of
/// passing a count comparison against nothing observed. Exactly one
/// complete record is required: a repeated record would otherwise
/// survive as identical healthy counts, and a partial write (no
/// trailing newline yet) keeps polling instead of parsing a prefix.
fn read_ledger_file(ledger: &Path) -> BTreeMap<String, u64> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Ok(text) = std::fs::read_to_string(ledger) {
            let records: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
            if !records.is_empty() && text.ends_with('\n') {
                assert_eq!(
                    records.len(),
                    1,
                    "the workload ledger must hold exactly one record: {records:?}"
                );
                let counts = parse_ledger(records[0]);
                assert!(
                    validate_workload_ledger(&counts),
                    "the workload ledger must have its known eight-counter shape: {counts:?}"
                );
                return counts;
            }
        }
        assert!(Instant::now() < deadline, "workload never wrote its ledger");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits for a non-hold workload and asserts its clean exit: the
/// ledger proves the fixture reached its write, the exit proves it
/// passed its own drift check. Hold workloads are killed by design
/// and never pass through here.
fn wait_workload_success(workload: &mut GuardedChild) {
    let status = workload.wait_expect("workload exit");
    assert!(status.success(), "workload exits clean");
}

/// The ledger producer validates shape: an impossible ledger file
/// (zero slot-list attempts, which the fixture cannot emit) never
/// yields counts — every exact cell inherits the guard.
#[test]
fn ledger_file_reader_rejects_an_impossible_ledger() {
    let dir = tempfile::tempdir().expect("cell dir");
    let ledger = dir.path().join("ledger.txt");
    std::fs::write(
        &ledger,
        format!(
            "LEDGER C_Initialize=1 C_Finalize=1 C_GetInfo={} C_GetSlotList=0 \
             C_GetSlotInfo=0 C_GetTokenInfo=0 C_GetMechanismList=0 C_GetMechanismInfo=0\n",
            u64::from(ITERS)
        ),
    )
    .expect("write impossible ledger");
    let rejected =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_ledger_file(&ledger)));
    assert!(
        rejected.is_err(),
        "an impossible ledger must not yield counts"
    );
}

/// A healthy ledger file still yields its counts through the same
/// validating producer.
#[test]
fn ledger_file_reader_accepts_a_healthy_ledger() {
    let dir = tempfile::tempdir().expect("cell dir");
    let ledger = dir.path().join("ledger.txt");
    let iters = u64::from(ITERS);
    std::fs::write(
        &ledger,
        format!(
            "LEDGER C_Initialize=1 C_Finalize=1 C_GetInfo={iters} C_GetSlotList={} \
             C_GetSlotInfo={iters} C_GetTokenInfo={iters} C_GetMechanismList={} \
             C_GetMechanismInfo={iters}\n",
            2 * iters,
            2 * iters,
        ),
    )
    .expect("write healthy ledger");
    let counts = read_ledger_file(&ledger);
    assert_eq!(counts.len(), 8);
    assert!(validate_workload_ledger(&counts));
}

/// The workload-exit gate fails loudly on a nonzero exit and passes
/// on a clean one (negative control for the gate every exact cell
/// applies to its non-hold workload).
#[test]
fn workload_exit_gate_fails_a_nonzero_exit() {
    fn guarded(argv0: &str) -> GuardedChild {
        let mut child = Command::new(argv0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn gate control");
        let stdout = child.stdout.take().expect("control stdout");
        GuardedChild::new(child, stdout)
    }
    wait_workload_success(&mut guarded("true"));
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_workload_success(&mut guarded("false"))
    }));
    assert!(
        failed.is_err(),
        "a nonzero workload exit must fail the gate"
    );
}

/// A ledger line repeating a counter name never yields counts: the
/// producer refuses duplicate keys before map insertion instead of
/// letting last-wins collapse a conflict into healthy counts.
#[test]
fn ledger_file_reader_rejects_a_duplicate_counter() {
    let dir = tempfile::tempdir().expect("cell dir");
    let ledger = dir.path().join("ledger.txt");
    let iters = u64::from(ITERS);
    std::fs::write(
        &ledger,
        format!(
            "LEDGER C_Initialize=0 C_Initialize=1 C_Finalize=1 C_GetInfo={iters} C_GetSlotList={} \
             C_GetSlotInfo={iters} C_GetTokenInfo={iters} C_GetMechanismList={} \
             C_GetMechanismInfo={iters}\n",
            2 * iters,
            2 * iters,
        ),
    )
    .expect("write duplicate-key ledger");
    let rejected =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_ledger_file(&ledger)));
    assert!(
        rejected.is_err(),
        "a conflicting repeated counter must not yield counts"
    );
}

/// A ledger file holding two records never yields counts: the
/// producer requires exactly one complete record instead of taking
/// the first matching line.
#[test]
fn ledger_file_reader_rejects_a_duplicate_record() {
    let dir = tempfile::tempdir().expect("cell dir");
    let ledger = dir.path().join("ledger.txt");
    let iters = u64::from(ITERS);
    let line = format!(
        "LEDGER C_Initialize=1 C_Finalize=1 C_GetInfo={iters} C_GetSlotList={} \
         C_GetSlotInfo={iters} C_GetTokenInfo={iters} C_GetMechanismList={} \
         C_GetMechanismInfo={iters}\n",
        2 * iters,
        2 * iters,
    );
    std::fs::write(&ledger, format!("{line}{line}")).expect("write duplicate-record ledger");
    let rejected =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_ledger_file(&ledger)));
    assert!(
        rejected.is_err(),
        "a repeated ledger record must not yield counts"
    );
}

/// A partial ledger write (no trailing newline yet) keeps polling
/// instead of parsing a prefix: the producer only accepts a complete
/// write, which a background completer supplies.
#[test]
fn ledger_file_reader_waits_for_a_complete_write() {
    let dir = tempfile::tempdir().expect("cell dir");
    let ledger = dir.path().join("ledger.txt");
    std::fs::write(&ledger, "LEDGER C_Initialize=1").expect("write partial ledger");
    let iters = u64::from(ITERS);
    let complete = format!(
        "LEDGER C_Initialize=1 C_Finalize=1 C_GetInfo={iters} C_GetSlotList={} \
         C_GetSlotInfo={iters} C_GetTokenInfo={iters} C_GetMechanismList={} \
         C_GetMechanismInfo={iters}\n",
        2 * iters,
        2 * iters,
    );
    let pending = ledger.clone();
    let completer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        std::fs::write(&pending, complete).expect("complete the ledger");
    });
    let counts = read_ledger_file(&ledger);
    completer.join().expect("completer finishes");
    assert_eq!(counts.len(), 8);
    assert!(
        validate_workload_ledger(&counts),
        "the completed write validates: {counts:?}"
    );
}

/// The exact KI-46 Keep/withheld-proof record shape: a zero-length
/// ended watch, withheld (`null`) windows, prearm-only sources.
fn ki46_exact_record_with_end(ended_by: &str) -> serde_json::Value {
    serde_json::json!({
        "path": "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "watch": {"since_ns": 1000, "state": "ended", "until_ns": 1000,
                  "ended_by": ended_by},
        "unobserved_windows": null,
        "sources": ["prearm"],
    })
}

/// The original KI-46 shape, whose zero-length watch ended by health loss.
fn ki46_exact_record() -> serde_json::Value {
    ki46_exact_record_with_end("health_loss")
}

/// Matching observed/ledger counts for the KI-46 shape tests.
fn ki46_exact_counts() -> (BTreeMap<String, u64>, BTreeMap<String, u64>) {
    let counts = BTreeMap::from([
        ("C_Initialize".to_string(), 1),
        ("C_GetSlotList".to_string(), 10),
    ]);
    (counts.clone(), counts)
}

/// The committed KI-46 ledger signature: the predicate's output must
/// equal the pinned row exactly, so ledger drift fails loudly here.
fn committed_ki46_signature() -> serde_json::Value {
    let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(manifest.join("tests/known-failing.json"))
        .expect("committed known-failing list");
    let document: serde_json::Value =
        serde_json::from_str(&text).expect("known-failing list is JSON");
    document["rows"]
        .as_array()
        .expect("known-failing rows")
        .iter()
        .find(|row| {
            row.get("test").and_then(|test| test.as_str())
                == Some("privileged_profile_pid_prearm_clean_exact_counts")
        })
        .expect("KI-46 row")
        .get("signature")
        .expect("KI-46 signature")
        .clone()
}

#[test]
fn ki46_exact_shape_reports_the_committed_signature() {
    let record = ki46_exact_record();
    let (observed, ledger) = ki46_exact_counts();
    assert_eq!(
        ki46_keep_signature(&record, &observed, &ledger),
        Some(committed_ki46_signature())
    );
}

#[test]
fn ki46_committed_signature_names_exactly_the_two_end_causes() {
    let signature = committed_ki46_signature();
    assert_eq!(
        signature.get("ended_by_one_of"),
        Some(&serde_json::json!(["health_loss", "scope_uncertain"]))
    );
    assert!(signature.get("ended_by").is_none());
}

#[test]
fn ki46_scope_uncertain_shape_reports_the_committed_signature() {
    let record = ki46_exact_record_with_end("scope_uncertain");
    let (observed, ledger) = ki46_exact_counts();
    assert_eq!(
        ki46_keep_signature(&record, &observed, &ledger),
        Some(committed_ki46_signature())
    );
}
