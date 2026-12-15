//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `--module-only` CLI cells: profile pins exactly the listed provider
//! file and scans nothing, yet a workload that loads the listed file
//! is counted exactly (ledger-equal counts, `unobserved_windows: []`,
//! `scan_ms == 0`). The verdict reads an honest `PARTIAL`: scan-
//! dependent causes are carved only behind a real attach proof,
//! while semantic-unverified slots and interface selection (which no
//! scan-less mode can establish) stay named — the cells pin the exact
//! remaining cause set per scope. The `--system` positive cell starts
//! the capture first and spawns the workload process after it; under
//! `--system` only the named host causes may remain beside them.
//! Twins: an unlisted copy the workload calls under `--system` leaves
//! zero records for its file, and an owned `run` releases its command
//! only after the listed file is pinned and attached. The workload C
//! is runtime-generated (the `prearm_witness_cli` GO-gated pattern),
//! so no committed fixture and no license row.

use std::collections::BTreeMap;
use std::os::unix::io::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const READY_LINE: &str = "p11scope: capturing:";
const MODE_LINE: &str = "discovery: module-only";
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

/// Brand-new provider copy at a cell-private path with a per-copy nonce,
/// so inode and sha256 are unique to the cell: counts for its sha can
/// only come from the cell's workload, under `--system` with no
/// ambient mapper of that inode.
fn unique_provider_copy(dir: &Path) -> PathBuf {
    static COPY_NONCE: AtomicU64 = AtomicU64::new(0);
    let copy = dir.join(format!(
        "libisolated-{}-{}.so",
        std::process::id(),
        COPY_NONCE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::copy(softhsm_path(), &copy).expect("copy provider");
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&copy)
            .expect("open copy for append");
        let mut trailer = [0u8; 256];
        trailer[..8].copy_from_slice(&COPY_NONCE.load(Ordering::Relaxed).to_le_bytes());
        trailer[8..12].copy_from_slice(&std::process::id().to_le_bytes());
        file.write_all(&trailer).expect("append unseen bytes");
    }
    copy
}

/// Private token dir + config + one initialized token; the config path
/// is exported as `SOFTHSM2_CONF` for the workload child only.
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
            "p30",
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
    let src = dir.join("workload.c");
    std::fs::write(&src, WORKLOAD_C).expect("write workload source");
    let out = dir.join("workload");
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

    /// Reads whatever the stream still holds (after exit, for failure
    /// diagnostics); never blocks past a short poll.
    fn read_available(&mut self) -> String {
        loop {
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll on our own pipe end.
            let ready = unsafe { libc::poll(&mut pfd, 1, 50) };
            if ready <= 0 || pfd.revents & libc::POLLIN == 0 {
                break;
            }
            let mut chunk = [0u8; 4096];
            // SAFETY: single read into a stack buffer.
            let got =
                unsafe { libc::read(self.fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
            if got <= 0 {
                break;
            }
            self.buf.extend_from_slice(&chunk[..got as usize]);
        }
        String::from_utf8_lossy(&self.buf).into_owned()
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

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_p11scope"))
}

/// Spawns the workload, waits for its `WAITING` line, returns the child.
fn spawn_workload(
    workload: &Path,
    module: &Path,
    go: &Path,
    ledger: &Path,
    conf: &Path,
    hold: bool,
) -> (GuardedChild, u32) {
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
    let stdout = child.stdout.take().expect("workload stdout");
    let mut guarded = GuardedChild::new(child, stdout);
    let waiting = guarded.next_line("workload WAITING");
    let pid: u32 = waiting
        .strip_prefix("WAITING pid=")
        .and_then(|rest| rest.trim().parse().ok())
        .unwrap_or_else(|| panic!("workload waits: {waiting:?}"));
    (guarded, pid)
}

/// Spawns a capture with stderr piped; returns the guarded child.
fn spawn_capture(args: &[String], conf: Option<&Path>) -> GuardedChild {
    let mut command = Command::new(bin());
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(conf) = conf {
        command.env("SOFTHSM2_CONF", conf);
    }
    let mut child = command.spawn().expect("spawn capture");
    let stderr = child.stderr.take().expect("capture stderr");
    GuardedChild::new(child, stderr)
}

/// Drains capture stderr until the ready line; returns true when the
/// module-only startup line was seen on the way.
fn wait_ready(capture: &mut GuardedChild) -> bool {
    let mut saw_mode = false;
    loop {
        let line = capture.next_line("capture ready");
        if line.contains(MODE_LINE) {
            saw_mode = true;
        }
        if line.contains(READY_LINE) {
            return saw_mode;
        }
    }
}

/// The workload ledger shape (the witness-cell relations): slot and
/// mechanism counts vary with the token's slot set, so validation is
/// by exact inter-counter relations, never a fixed table.
fn validate_ledger(ledger: &BTreeMap<String, u64>) -> bool {
    const NAMES: [&str; 8] = [
        "C_Initialize",
        "C_Finalize",
        "C_GetInfo",
        "C_GetSlotList",
        "C_GetSlotInfo",
        "C_GetTokenInfo",
        "C_GetMechanismList",
        "C_GetMechanismInfo",
    ];
    if ledger.len() != NAMES.len() || NAMES.iter().any(|name| !ledger.contains_key(*name)) {
        return false;
    }
    let get = |name: &str| ledger[name];
    let iters = u64::from(ITERS);
    if get("C_Initialize") != 1 || get("C_Finalize") != 1 || get("C_GetInfo") != iters {
        return false;
    }
    if !(iters..=2 * iters).contains(&get("C_GetSlotList")) {
        return false;
    }
    if get("C_GetSlotInfo") != get("C_GetTokenInfo") {
        return false;
    }
    let iters_with_slots = get("C_GetSlotList").saturating_sub(iters);
    if get("C_GetSlotInfo") < iters_with_slots
        || get("C_GetSlotInfo") > iters_with_slots.saturating_mul(64)
    {
        return false;
    }
    get("C_GetMechanismList") == get("C_GetSlotInfo").saturating_add(get("C_GetMechanismInfo"))
        && get("C_GetMechanismInfo") <= get("C_GetSlotInfo")
}

/// Reads the LEDGER file and requires exactly the expected counts:
/// silence, a partial write, a duplicate record or any drift fails.
fn read_expected_ledger(ledger: &Path) -> BTreeMap<String, u64> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Ok(text) = std::fs::read_to_string(ledger)
            && text.ends_with('\n')
        {
            let records: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
            if records.len() == 1 {
                let mut counts = BTreeMap::new();
                let body = records[0]
                    .strip_prefix("LEDGER ")
                    .unwrap_or_else(|| panic!("not a ledger line: {:?}", records[0]));
                for pair in body.split_whitespace() {
                    let (name, count) = pair.split_once('=').expect("ledger pair");
                    let count = count.parse::<u64>().expect("ledger count");
                    assert!(
                        counts.insert(name.to_string(), count).is_none(),
                        "duplicate ledger counter {name}"
                    );
                }
                assert!(
                    validate_ledger(&counts),
                    "workload ledger drifted: {counts:?}"
                );
                return counts;
            }
        }
        assert!(Instant::now() < deadline, "workload never wrote its ledger");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The discovery record for `module` (fails loud when absent).
fn module_record<'a>(profile: &'a serde_json::Value, module: &Path) -> &'a serde_json::Value {
    let want = module.to_str().expect("utf8 module path");
    let modules = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("discovery"))
        .and_then(|discovery| discovery.as_array())
        .expect("evidence.discovery array");
    modules
        .iter()
        .find(|record| record.get("path").and_then(|p| p.as_str()) == Some(want))
        .unwrap_or_else(|| {
            panic!(
                "no module record for {want}; modules present: {:?}",
                modules
                    .iter()
                    .map(|record| record.get("path"))
                    .collect::<Vec<_>>()
            )
        })
}

/// Per-function completed-call counts for the module with `sha256`.
fn function_calls(profile: &serde_json::Value, sha256: &str) -> BTreeMap<String, u64> {
    let rows = profile
        .get("functions")
        .and_then(|functions| functions.as_array())
        .expect("functions array");
    let mut counts = BTreeMap::new();
    for row in rows {
        let row_sha = row
            .get("module")
            .and_then(|module| module.get("sha256"))
            .and_then(|sha| sha.as_str());
        if row_sha != Some(sha256) {
            continue;
        }
        let calls = row.get("calls").and_then(|c| c.as_u64()).unwrap_or(0);
        if calls == 0 {
            continue;
        }
        for name in row
            .get("names")
            .and_then(|n| n.as_array())
            .expect("function names")
        {
            let name = name.as_str().expect("function name");
            *counts.entry(name.to_string()).or_insert(0) += calls;
        }
    }
    counts
}

fn record_sha256(record: &serde_json::Value) -> &str {
    record
        .get("sha256")
        .and_then(|sha| sha.as_str())
        .expect("record sha256")
}

/// Exact counts in both directions against the workload ledger.
fn assert_exact_counts(observed: &BTreeMap<String, u64>, ledger: &BTreeMap<String, u64>) {
    assert_eq!(
        observed, ledger,
        "observed counts must equal the ledger exactly"
    );
}

/// Every verdict cause name across the three gap classes.
fn verdict_causes(profile: &serde_json::Value) -> std::collections::BTreeSet<String> {
    let gap_classes = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("gap_classes"))
        .expect("gap_classes object");
    let mut causes = std::collections::BTreeSet::new();
    for class in ["observation", "attribution", "semantics"] {
        let list = gap_classes
            .get(class)
            .and_then(|entry| entry.get("causes"))
            .and_then(|causes| causes.as_array())
            .unwrap_or_else(|| panic!("gap_classes.{class}.causes array"));
        for cause in list {
            causes.insert(
                cause
                    .as_str()
                    .unwrap_or_else(|| panic!("cause name is a string"))
                    .to_string(),
            );
        }
    }
    causes
}

/// The verdict's remaining causes are exactly `expected` (quiet scopes
/// are deterministic; `--system` uses the subset form below).
fn assert_exact_verdict_causes(profile: &serde_json::Value, expected: &[&str]) {
    let want: std::collections::BTreeSet<String> =
        expected.iter().map(|cause| (*cause).to_string()).collect();
    assert_eq!(
        verdict_causes(profile),
        want,
        "remaining verdict causes must match exactly"
    );
}

/// Loader discovery is structurally clean in module-only mode: no
/// loader was ever armed, so every loader counter reads zero.
fn assert_loader_discovery_clean(profile: &serde_json::Value) {
    let loader = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("loader_discovery"))
        .expect("loader_discovery object");
    let zero = |parent: &serde_json::Value, key: &str| {
        parent
            .get(key)
            .and_then(|value| value.as_u64())
            .unwrap_or_else(|| panic!("loader_discovery.{key} counter"))
    };
    assert_eq!(zero(loader, "hits"), 0, "no loader hit: {loader:?}");
    assert_eq!(zero(loader, "benign_hits"), 0, "{loader:?}");
    assert_eq!(zero(loader, "state_read_failures"), 0, "{loader:?}");
    for group in ["strategies", "dlopen_timing", "initial_set_timing"] {
        let timers = loader
            .get(group)
            .unwrap_or_else(|| panic!("loader_discovery.{group} object"));
        for key in timers.as_object().expect("loader timing object").keys() {
            assert_eq!(zero(timers, key), 0, "{group}.{key}: {loader:?}");
        }
    }
    let capture = loader
        .get("initial_set_capture")
        .expect("initial_set_capture object");
    for key in ["eligible", "none", "pause_protected"] {
        assert_eq!(
            zero(capture, key),
            0,
            "initial_set_capture.{key}: {loader:?}"
        );
    }
}

/// The shared module-only evidence assertions: mode key, zero scan
/// time, and the named completeness.
fn assert_module_only_evidence(profile: &serde_json::Value, completeness: &str) {
    let evidence = profile.get("evidence").expect("evidence object");
    assert_eq!(
        evidence
            .get("discovery_mode")
            .and_then(|mode| mode.as_str()),
        Some("module-only"),
        "discovery_mode stamp: {evidence:?}"
    );
    assert_eq!(
        evidence.get("scan_ms").and_then(|ms| ms.as_u64()),
        Some(0),
        "module-only runs no scan: {evidence:?}"
    );
    assert_eq!(
        evidence
            .get("completeness")
            .and_then(|value| value.as_str()),
        Some(completeness),
        "completeness: {profile:?}"
    );
}

#[test]
#[ignore = "privileged: module-only profile --pid positive cell"]
fn privileged_profile_pid_module_only_exact_counts() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger_path = dir.path().join("ledger.txt");
    let out = dir.path().join("out.json");
    // HOLD: the workload stays mapped until the capture ends, so the
    // named generation never exits mid-capture.
    let (_workload, pid) = spawn_workload(&workload, &module, &go, &ledger_path, &conf, true);
    let module_text = module.to_str().expect("utf8 module").to_string();
    let args = vec![
        "profile".to_string(),
        "--pid".to_string(),
        pid.to_string(),
        "--module-only".to_string(),
        module_text,
        "--duration".to_string(),
        "8".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ];
    let mut capture = spawn_capture(&args, None);
    let saw_mode = wait_ready(&mut capture);
    assert!(saw_mode, "startup stderr names the module-only mode");
    std::fs::write(&go, b"go\n").expect("release the workload");
    let ledger = read_expected_ledger(&ledger_path);
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let profile: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read profile"))
            .expect("profile is JSON");
    assert_module_only_evidence(&profile, "PARTIAL");
    assert_exact_verdict_causes(
        &profile,
        &["semantic_unverified_slots", "interface_selection"],
    );
    assert_loader_discovery_clean(&profile);
    let record = module_record(&profile, &module);
    assert_eq!(
        record.get("sources"),
        Some(&serde_json::json!(["prearm"])),
        "pinned-only record: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
}

/// `--pid` target-exit termination: with no `--duration`, the capture
/// must end by itself when the named workload exits (every discovery
/// record is dropped in this mode, so exit detection polls the
/// retained view pin). The harness timeout turns a stall into a loud
/// failure. Exact counts and the honest remaining causes still hold.
#[test]
#[ignore = "privileged: module-only profile --pid target-exit cell"]
fn privileged_profile_pid_module_only_target_exit_ends_capture() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger_path = dir.path().join("ledger.txt");
    let out = dir.path().join("out.json");
    let (mut workload, pid) = spawn_workload(&workload, &module, &go, &ledger_path, &conf, false);
    let args = vec![
        "profile".to_string(),
        "--pid".to_string(),
        pid.to_string(),
        "--module-only".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ];
    let mut capture = spawn_capture(&args, None);
    let saw_mode = wait_ready(&mut capture);
    assert!(saw_mode, "startup stderr names the module-only mode");
    std::fs::write(&go, b"go\n").expect("release the workload");
    let ledger = read_expected_ledger(&ledger_path);
    let status = workload.wait_expect("workload");
    assert!(status.success(), "workload exits clean");
    // No --duration: only target-exit detection can end this capture.
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let profile: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read profile"))
            .expect("profile is JSON");
    assert_module_only_evidence(&profile, "PARTIAL");
    assert_loader_discovery_clean(&profile);
    let causes = verdict_causes(&profile);
    assert!(
        causes.contains("semantic_unverified_slots"),
        "honest partial: {causes:?}"
    );
    for cause in &causes {
        assert!(
            cause == "semantic_unverified_slots" || cause == "interface_selection",
            "only the honest causes may remain: {causes:?}"
        );
    }
    let record = module_record(&profile, &module);
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
}

/// The `--system` positive cell: the capture starts FIRST, then a new
/// workload process loads the listed copy. Exact counts for the listed
/// module, mode disclosure, zero scan time, exactly one (listed)
/// module record, and a verdict whose remaining causes are only the
/// named non-scan causes (semantic/interface, plus host descendant
/// tracking gaps on a busy host) — never a scan-dependent cause.
#[test]
#[ignore = "privileged: module-only profile --system positive cell"]
fn privileged_profile_system_module_only_exact_counts() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger_path = dir.path().join("ledger.txt");
    let out = dir.path().join("out.json");
    let args = vec![
        "profile".to_string(),
        "--system".to_string(),
        "--module-only".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "--duration".to_string(),
        "10".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ];
    let mut capture = spawn_capture(&args, None);
    let saw_mode = wait_ready(&mut capture);
    assert!(saw_mode, "startup stderr names the module-only mode");
    // The workload process is born after p11scope is capturing.
    let (mut workload, _pid) = spawn_workload(&workload, &module, &go, &ledger_path, &conf, false);
    std::fs::write(&go, b"go\n").expect("release the workload");
    let ledger = read_expected_ledger(&ledger_path);
    let status = workload.wait_expect("workload");
    assert!(status.success(), "workload exits clean");
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let profile: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read profile"))
            .expect("profile is JSON");
    assert_module_only_evidence(&profile, "PARTIAL");
    assert_loader_discovery_clean(&profile);
    let record = module_record(&profile, &module);
    assert_eq!(
        record.get("sources"),
        Some(&serde_json::json!(["prearm"])),
        "pinned-only record: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    let modules = profile
        .get("evidence")
        .and_then(|evidence| evidence.get("discovery"))
        .and_then(|discovery| discovery.as_array())
        .expect("evidence.discovery array");
    assert_eq!(modules.len(), 1, "only the listed module is recorded");
    assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
    let causes = verdict_causes(&profile);
    let allowed: std::collections::BTreeSet<&str> = [
        "semantic_unverified_slots",
        "interface_selection",
        "pid_descendant_gaps",
    ]
    .into_iter()
    .collect();
    assert!(
        causes.iter().all(|cause| allowed.contains(cause.as_str())),
        "only named non-scan host causes may remain: {causes:?}"
    );
    assert!(
        causes.contains("semantic_unverified_slots"),
        "honest partial names the unverified slots: {causes:?}"
    );
    for scan_cause in [
        "scan_unavailable",
        "modules_skipped",
        "discovery_ring_loss",
        "loader_discovery",
        "unprotected_live_windows",
        "discovery_uncorroborated",
    ] {
        assert!(
            !causes.contains(scan_cause),
            "scan-dependent cause {scan_cause} carved behind proof: {causes:?}"
        );
    }
}

#[test]
#[ignore = "privileged: module-only profile --system unlisted-provider twin"]
fn privileged_profile_system_module_only_unlisted_zero_records() {
    let dir = tempfile::tempdir().expect("cell dir");
    let listed = unique_provider_copy(dir.path());
    let unlisted = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    let go = dir.path().join("go");
    let ledger_path = dir.path().join("ledger.txt");
    let out = dir.path().join("out.json");
    let args = vec![
        "profile".to_string(),
        "--system".to_string(),
        "--module-only".to_string(),
        listed.to_str().expect("utf8 listed").to_string(),
        "--duration".to_string(),
        "8".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ];
    let mut capture = spawn_capture(&args, None);
    let saw_mode = wait_ready(&mut capture);
    assert!(saw_mode, "startup stderr names the module-only mode");
    // The workload process is born after p11scope is capturing.
    let (mut workload, _pid) =
        spawn_workload(&workload, &unlisted, &go, &ledger_path, &conf, false);
    std::fs::write(&go, b"go\n").expect("release the workload");
    let ledger = read_expected_ledger(&ledger_path);
    assert!(
        ledger.values().sum::<u64>() > 0,
        "the workload really called the unlisted copy"
    );
    let status = workload.wait_expect("workload");
    assert!(status.success(), "workload exits clean");
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let profile: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read profile"))
            .expect("profile is JSON");
    let evidence = profile.get("evidence").expect("evidence object");
    assert_eq!(
        evidence
            .get("discovery_mode")
            .and_then(|mode| mode.as_str()),
        Some("module-only")
    );
    assert_eq!(evidence.get("scan_ms").and_then(|ms| ms.as_u64()), Some(0));
    let modules = evidence
        .get("discovery")
        .and_then(|discovery| discovery.as_array())
        .expect("evidence.discovery array");
    let unlisted_text = unlisted.to_str().expect("utf8 unlisted");
    assert!(
        modules
            .iter()
            .all(|record| record.get("path").and_then(|p| p.as_str()) != Some(unlisted_text)),
        "zero records for the unlisted copy: {:?}",
        modules
            .iter()
            .map(|record| record.get("path"))
            .collect::<Vec<_>>()
    );
    let listed_record = module_record(&profile, &listed);
    assert_eq!(
        listed_record.get("sources"),
        Some(&serde_json::json!(["prearm"])),
        "pinned-only record: {}",
        serde_json::to_string_pretty(listed_record).unwrap_or_default()
    );
    assert_eq!(
        function_calls(&profile, record_sha256(listed_record)),
        BTreeMap::new(),
        "the listed copy was never called"
    );
}

#[test]
#[ignore = "privileged: module-only run positive cell"]
fn privileged_run_module_only_exact_counts() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = unique_provider_copy(dir.path());
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    // The owned child runs as the invoker, not as root: its ledger and
    // token files live in a world-accessible work dir (the report
    // itself stays in the trusted cell dir).
    let work = dir.path().join("work");
    std::fs::create_dir(&work).expect("work dir");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o777))
            .expect("open work dir");
        let mut stack = vec![dir.path().join("tokens")];
        while let Some(current) = stack.pop() {
            let is_dir = current.is_dir();
            std::fs::set_permissions(
                &current,
                std::fs::Permissions::from_mode(if is_dir { 0o777 } else { 0o666 }),
            )
            .expect("open token path");
            if is_dir {
                for entry in std::fs::read_dir(&current).expect("read token dir") {
                    stack.push(entry.expect("token entry").path());
                }
            }
        }
    }
    let go = work.join("go");
    let ledger_path = work.join("ledger.txt");
    let out = dir.path().join("out.json");
    // GO pre-created: the owned workload runs the moment the barrier
    // releases it, after the listed file pinned and attached.
    std::fs::write(&go, b"go\n").expect("pre-create GO");
    let args = vec![
        "run".to_string(),
        "--module-only".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
        "--".to_string(),
        workload.to_str().expect("utf8 workload").to_string(),
        module.to_str().expect("utf8 module").to_string(),
        go.to_str().expect("utf8 go").to_string(),
        ledger_path.to_str().expect("utf8 ledger").to_string(),
        ITERS.to_string(),
    ];
    let mut capture = spawn_capture(&args, Some(&conf));
    let status = capture.wait_expect("run capture");
    assert!(
        status.success(),
        "run exits clean: {status:?}; stderr: {}",
        capture.read_available()
    );
    let ledger = read_expected_ledger(&ledger_path);
    let profile: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read profile"))
            .expect("profile is JSON");
    assert_module_only_evidence(&profile, "PARTIAL");
    assert_exact_verdict_causes(
        &profile,
        &["semantic_unverified_slots", "interface_selection"],
    );
    assert_loader_discovery_clean(&profile);
    let record = module_record(&profile, &module);
    assert_eq!(
        record.get("sources"),
        Some(&serde_json::json!(["prearm"])),
        "pinned-only record: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_eq!(
        record.get("unobserved_windows"),
        Some(&serde_json::Value::Array(vec![])),
        "windows empty: {}",
        serde_json::to_string_pretty(record).unwrap_or_default()
    );
    assert_exact_counts(&function_calls(&profile, record_sha256(record)), &ledger);
}
