
/// Build-output directory name for the proof object, mirroring the
/// counter-bank `counts-bank-growth-v2` selection contract.
pub(crate) const PROOF_OUTPUTS: &str = "image-bank-proof-v1";
/// Proof object file name inside [`PROOF_OUTPUTS`].
pub(crate) const PROOF_OBJECT_NAME: &str = "p11scope-ebpf-image-bank-proof-v1";
/// Cut headroom `H`: the Session prepares the next bank once the live
/// bank's `next_ticket` reaches `LIMIT - H`.
pub(crate) const CUT_HEADROOM: u64 = 1024;
/// Real per-bank ticket limit: the shared production budget. Never reset.
pub(crate) const TICKET_LIMIT: u64 = p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT;
/// Cut trigger: `LIMIT - H`.
pub(crate) const CUT_TRIGGER: u64 = TICKET_LIMIT - CUT_HEADROOM;
/// Attach cookie for every Singles link (one value so
/// dispatcher-observed and directly-observed cookies must be identical).
pub(crate) const COOKIE_SINGLES: u64 = 0x5151_5151_5151_5151;
/// Attach cookie for every Multi link.
pub(crate) const COOKIE_MULTI: u64 = 0x6d6d_6d6d_6d6d_6d6d;

/// Proof roots, in load order: Rust dispatcher/slot/return/reference
/// roots, then the native birth-dispatcher, birth, exec and query roots.
pub(crate) const PROOF_ROOTS: [&str; 11] = [
    "p11_bank_disp_enter",
    "p11_bank_disp_enter_multi",
    "p11_bank_entry_a",
    "p11_bank_entry_b",
    "p11_bank_return",
    "p11_bank_ref_entry",
    "p11_bank_disp_birth",
    "p11_bank_birth_a",
    "p11_bank_birth_b",
    "p11_bank_exec_cover",
    "p11_bank_query_cover",
];

/// Query request/row slot word layout: low 10 bits stay the production
/// row index, bit 10 carries the bank, bits 11+ the incarnation.
pub(crate) const ROW_INDEX_MASK: u64 = 0x3ff;
/// Bit carrying the bank slot in a request/row slot word.
pub(crate) const ROW_BANK_BIT: u32 = 10;
/// Shift of the incarnation in a request/row slot word.
pub(crate) const ROW_INCARNATION_SHIFT: u32 = 11;
/// R0 route word offset inside the 288-byte START value (`async_value`).
pub(crate) const ROUTE_OFF: usize = 88;
/// Marker offset inside the START value (`object_required`, zero here).
pub(crate) const MARKER_OFF: usize = 264;
/// Cookie offset inside the START value (`image.task_cookie`).
pub(crate) const COOKIE_OFF: usize = 272;
/// Exec-id offset inside the START value (`image.exec_id`).
pub(crate) const EXEC_OFF: usize = 280;
/// START value size.
pub(crate) const START_SIZE: usize = 288;
/// Route word bit 63: route valid.
pub(crate) const ROUTE_VALID: u64 = 1 << 63;
/// Route word bit 62: bank slot.
pub(crate) const ROUTE_BANK: u64 = 1 << 62;
/// Route word low 32 bits: incarnation.
pub(crate) const ROUTE_INC_MASK: u64 = 0xffff_ffff;
/// Query row status READY.
pub(crate) const ROW_STATUS_READY: u32 = 1;
/// Query row status UNKNOWN.
pub(crate) const ROW_STATUS_UNKNOWN: u32 = 2;
/// Fixture probed symbol.
pub(crate) const TARGET_SYMBOL: &str = "p11_bank_target";
/// Fixture source, compiled at test time like the instance fixtures.
const FIXTURE_SOURCE: &str = include_str!("../../../tests/fixtures/image-bank-proof.c");

fn u64_at(bytes: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes(bytes[off..off + 8].try_into().expect("u64 field"))
}

fn put_u64(bytes: &mut [u8], off: usize, value: u64) {
    bytes[off..off + 8].copy_from_slice(&value.to_ne_bytes());
}

fn u32_at(bytes: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(bytes[off..off + 4].try_into().expect("u32 field"))
}

/// Decoded `BANK_SELECT` value: the flip word (bank, incarnation)
/// plus the fixed per-slot incarnation each bank entry stamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BankSelect {
    pub bank: u64,
    pub incarnation: u64,
    pub fixed: [u64; 2],
}

/// `IMAGE_BANK_ACCOUNT` value size: 8 attribution words plus 5
/// per-cause admission-failure words (C `struct bank_account`).
const BANK_ACCOUNT_SIZE: usize = 104;

/// Decoded `IMAGE_BANK_ACCOUNT` row: the named proof-only per-bank
/// attribution counter (T-F2 names it, T-I0 disposes it). Every
/// enter-core refusal lands in exactly one failure bucket, so
/// `admitted + cookie_failures + seed_failures + start_present +
/// start_insert_failures` equals the ledger calls; `start_insert_errno`
/// carries the last START insert failure as a negative errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct BankAccount {
    pub admitted: u64,
    pub completed: u64,
    pub live: u64,
    pub faults: u64,
    pub obs_cookie: u64,
    pub obs_ip: u64,
    pub stash_cookie: u64,
    pub stash_ip: u64,
    pub cookie_failures: u64,
    pub seed_failures: u64,
    pub start_present: u64,
    pub start_insert_failures: u64,
    pub start_insert_errno: u64,
}

/// Decoded ticket-control prefix (shared by `COOKIE_CTL`/`COOKIE_CTL_B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct BankControl {
    pub limit: u64,
    pub next_ticket: u64,
    pub unavailable: u64,
    pub create_failures: u64,
    pub retry_exhausted: u64,
}

/// Decoded query row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QueryRow {
    pub generation: u64,
    pub cookie: u64,
    pub exec_id: u64,
    pub sequence: u64,
    pub slot: u32,
    pub status: u32,
}

fn decode_select(bytes: &[u8; BANK_SELECT_SIZE]) -> BankSelect {
    BankSelect {
        bank: u64_at(bytes, 0),
        incarnation: u64_at(bytes, 8),
        fixed: [u64_at(bytes, 16), u64_at(bytes, 24)],
    }
}

fn decode_account(bytes: &[u8; BANK_ACCOUNT_SIZE]) -> BankAccount {
    BankAccount {
        admitted: u64_at(bytes, 0),
        completed: u64_at(bytes, 8),
        live: u64_at(bytes, 16),
        faults: u64_at(bytes, 24),
        obs_cookie: u64_at(bytes, 32),
        obs_ip: u64_at(bytes, 40),
        stash_cookie: u64_at(bytes, 48),
        stash_ip: u64_at(bytes, 56),
        cookie_failures: u64_at(bytes, 64),
        seed_failures: u64_at(bytes, 72),
        start_present: u64_at(bytes, 80),
        start_insert_failures: u64_at(bytes, 88),
        start_insert_errno: u64_at(bytes, 96),
    }
}

fn decode_control(bytes: &[u8; 40]) -> BankControl {
    BankControl {
        limit: u64_at(bytes, 0),
        next_ticket: u64_at(bytes, 8),
        unavailable: u64_at(bytes, 16),
        create_failures: u64_at(bytes, 24),
        retry_exhausted: u64_at(bytes, 32),
    }
}

fn decode_row(bytes: &[u8; 40]) -> QueryRow {
    QueryRow {
        generation: u64_at(bytes, 0),
        cookie: u64_at(bytes, 8),
        exec_id: u64_at(bytes, 16),
        sequence: u64_at(bytes, 24),
        slot: u32_at(bytes, 32),
        status: u32_at(bytes, 36),
    }
}

/// Slot lifecycle, driver side (mirrors the E1 model states).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlotState {
    Empty,
    Prepared,
    Current,
    Retained,
    Reclaimed,
}

/// Which dispatcher shape a cell attaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Backend {
    Singles,
    Multi,
}

/// One loaded proof object: the dispatcher load (role `Dispatch`, owns
/// the shared select/gate/arrays in multi-load cells) or a bank load.
pub(crate) struct BankLoad {
    pub bpf: aya::Ebpf,
}

impl BankLoad {
    fn array<const N: usize>(&self, name: &str, key: u32) -> anyhow::Result<[u8; N]> {
        let map = self.bpf.map(name).expect("proof map present");
        let array = aya::maps::Array::<_, [u8; N]>::try_from(map)?;
        Ok(array.get(&key, 0)?)
    }

    fn array_set<const N: usize>(
        &mut self,
        name: &str,
        key: u32,
        value: [u8; N],
    ) -> anyhow::Result<()> {
        let map = self.bpf.map_mut(name).expect("proof map present");
        let mut array = aya::maps::Array::<_, [u8; N]>::try_from(map)?;
        array.set(key, value, 0)?;
        Ok(())
    }

    fn hash_get<const K: usize, const V: usize>(
        &self,
        name: &str,
        key: &[u8; K],
    ) -> anyhow::Result<Option<[u8; V]>> {
        let map = self.bpf.map(name).expect("proof map present");
        let hash = aya::maps::HashMap::<_, [u8; K], [u8; V]>::try_from(map)?;
        match hash.get(key, 0) {
            Ok(value) => Ok(Some(value)),
            Err(aya::maps::MapError::KeyNotFound | aya::maps::MapError::ElementNotFound) => {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn hash_insert<const K: usize, const V: usize>(
        &mut self,
        name: &str,
        key: &[u8; K],
        value: [u8; V],
    ) -> anyhow::Result<()> {
        let map = self.bpf.map_mut(name).expect("proof map present");
        let mut hash = aya::maps::HashMap::<_, [u8; K], [u8; V]>::try_from(map)?;
        hash.insert(key, value, 0)?;
        Ok(())
    }

    fn hash_remove<const K: usize, const V: usize>(
        &mut self,
        name: &str,
        key: &[u8; K],
    ) -> anyhow::Result<()> {
        let map = self.bpf.map_mut(name).expect("proof map present");
        let mut hash = aya::maps::HashMap::<_, [u8; K], [u8; V]>::try_from(map)?;
        hash.remove(key)?;
        Ok(())
    }

    /// Clear an owner array slot (tail calls through it fail closed).
    fn array_clear(&mut self, array: &str, index: u32) -> anyhow::Result<()> {
        let map = self.bpf.map_mut(array).expect("proof array present");
        let mut programs = aya::maps::ProgramArray::try_from(map)?;
        programs.clear_index(&index)?;
        Ok(())
    }

    fn map_data(&self, name: &str) -> &aya::maps::MapData {
        let map = self.bpf.map(name).expect("proof map present");
        // Every variant class the proof object holds: plain, LRU
        // and per-CPU arrays/hashes, program arrays, the ringbufs,
        // the cgroup array, and task storages (which load
        // unsupported). Anything else fails loudly by name.
        match map {
            aya::maps::Map::Array(data)
            | aya::maps::Map::HashMap(data)
            | aya::maps::Map::LruHashMap(data)
            | aya::maps::Map::ProgramArray(data)
            | aya::maps::Map::PerCpuArray(data)
            | aya::maps::Map::PerCpuHashMap(data)
            | aya::maps::Map::RingBuf(data)
            | aya::maps::Map::CgroupArray(data)
            | aya::maps::Map::Unsupported(data) => data,
            _ => panic!("unexpected {name} proof map variant"),
        }
    }

    fn map_id(&self, name: &str) -> anyhow::Result<u32> {
        Ok(self.map_data(name).info()?.id())
    }

    /// Kernel `memlock` bytes charged for one map, from fdinfo.
    fn map_memlock(&self, name: &str) -> anyhow::Result<u64> {
        let raw = self.map_data(name).fd().as_fd().as_raw_fd();
        let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{raw}"))?;
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("memlock:") {
                return Ok(value.trim().parse()?);
            }
        }
        anyhow::bail!("fdinfo for {name} has no memlock line")
    }
}

/// Shared maps every bank load reuses through pins in multi-load cells.
/// Bank loads keep only their own ticket/cookie/index/continuity maps.
/// Both query maps are shared: the driver publishes requests+control in
/// `shared` but runs the cover in the owning bank load, whose private
/// control would read generation 0 and return 1 (EAGAIN) on entry.
const SHARED_PIN_MAPS: [&str; 9] = [
    "BANK_SELECT",
    "BANK_GATE",
    "BANK_PROGS_SINGLES",
    "BANK_PROGS_MULTI",
    "BANK_PROGS_BIRTH",
    "IMAGE_BANK_ACCOUNT",
    "START",
    "IMAGE_QUERY_REQUESTS",
    "IMAGE_QUERY_CTL",
];
/// Proof-owned map names for the N4 count (10 added maps under R0).
const PROOF_MAP_NAMES: [&str; 10] = [
    "TASK_COOKIE_B",
    "COOKIE_CTL_B",
    "IMAGE_CONTINUITY_B",
    "IMAGE_TGID_INDEX_B",
    "BANK_SELECT",
    "BANK_GATE",
    "BANK_PROGS_SINGLES",
    "BANK_PROGS_MULTI",
    "BANK_PROGS_BIRTH",
    "IMAGE_BANK_ACCOUNT",
];

/// Cgroup-free private bpffs mount point name inside the cell dir.
const BPFFS_DIR: &str = "bpffs";

/// Compile the fixture binary into `dir`.
fn compile_fixture(dir: &Path) -> anyhow::Result<PathBuf> {
    let pinned = std::env::var(PROOF_FIXTURE_OVERRIDE_ENV)
        .ok()
        .filter(|path| !path.is_empty());
    let output = resolve_fixture_path(dir, pinned.as_deref());
    if pinned.is_some() {
        let bytes = std::fs::read(&output)?;
        let digest = sha2::Sha256::digest(&bytes);
        println!(
            "P11_BANK_PROOF_FIXTURE path={} sha256={}",
            output.display(),
            p11scope_manifest::identity::hex(&digest)
        );
        return Ok(output);
    }
    let source = dir.join("image-bank-proof.c");
    std::fs::write(&source, FIXTURE_SOURCE)?;
    let result = Command::new("cc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread"])
        .arg(&source)
        .arg("-o")
        .arg(&output)
        .output()?;
    anyhow::ensure!(
        result.status.success(),
        "fixture compilation failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(output)
}

/// Runtime override for the proof object path, read by
/// [`proof_object_path`]. Proof flavor only: this module exists solely
/// in cfg(test) proof builds. Lets a root run pin the exact object
/// bytes a libtest loads, so a pre-fix control carries its own object
/// instead of whatever a rebuilding worktree's `OUT_DIR` holds.
pub(crate) const PROOF_OBJECT_OVERRIDE_ENV: &str = "P11SCOPE_IMAGE_BANK_PROOF_OBJECT";

/// Resolve the proof object path: an explicit non-empty override
/// wins, otherwise the baked `OUT_DIR` object.
fn resolve_proof_object_path(override_path: Option<&str>) -> PathBuf {
    match override_path {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => Path::new(env!("OUT_DIR"))
            .join(PROOF_OUTPUTS)
            .join(PROOF_OBJECT_NAME),
    }
}

fn proof_object_path() -> PathBuf {
    resolve_proof_object_path(std::env::var(PROOF_OBJECT_OVERRIDE_ENV).ok().as_deref())
}

/// Runtime override for the proof fixture path. Proof flavor only:
/// this module exists solely in cfg(test) proof builds. Lets a root
/// run pin a prebuilt fixture (the Fedora E4 leg builds nothing on
/// that host) instead of compiling the fixture in the cell.
pub(crate) const PROOF_FIXTURE_OVERRIDE_ENV: &str = "P11SCOPE_IMAGE_BANK_PROOF_FIXTURE";

/// Resolve the proof fixture path: an explicit non-empty override
/// wins, otherwise the cell-local build output.
fn resolve_fixture_path(dir: &Path, override_path: Option<&str>) -> PathBuf {
    match override_path {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => dir.join("image-bank-fixture"),
    }
}

/// Read the proof object plus its identity line for the cell log, so
/// every root run names the object bytes it loaded.
fn proof_object_bytes() -> anyhow::Result<Vec<u8>> {
    let path = proof_object_path();
    let bytes = std::fs::read(&path)?;
    let digest = sha2::Sha256::digest(&bytes);
    println!(
        "P11_BANK_PROOF_OBJECT path={} sha256={}",
        path.display(),
        p11scope_manifest::identity::hex(&digest)
    );
    Ok(bytes)
}

fn default_object_bytes() -> anyhow::Result<Vec<u8>> {
    let path = Path::new(env!("OUT_DIR")).join("p11scope-ebpf");
    Ok(std::fs::read(&path)?)
}

fn cell_dir(tag: &str) -> anyhow::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-image-bank-proof-{tag}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Mount a private bpffs for pin reuse, owned by this cell only.
fn mount_bpffs(dir: &Path) -> anyhow::Result<PathBuf> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let point = dir.join(BPFFS_DIR);
    std::fs::create_dir_all(&point)?;
    let source = CString::new("bpf")?;
    let target = CString::new(point.as_os_str().as_bytes())?;
    let fstype = CString::new("bpf")?;
    // SAFETY: mount(2) with valid NUL-terminated arguments; the cell runs
    // as root and unmounts this private mount when done.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            0,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        anyhow::bail!(
            "mounting private bpffs failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(point)
}

fn unmount_bpffs(point: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    if let Ok(target) = CString::new(point.as_os_str().as_bytes()) {
        // SAFETY: unmount(2) on a mount this cell owns.
        unsafe {
            libc::umount(target.as_ptr());
        }
    }
}

/// Drop guard for a cell-private bpffs mount: unmounts when dropped,
/// including panic unwinding anywhere in multi-load setup. The guard is
/// armed the moment the mount succeeds, before any fallible step.
struct BpffsGuard {
    point: Option<PathBuf>,
    unmount: fn(&Path),
}

impl BpffsGuard {
    fn armed(point: PathBuf) -> Self {
        Self {
            point: Some(point),
            unmount: unmount_bpffs,
        }
    }

    #[cfg(test)]
    fn armed_with(point: PathBuf, unmount: fn(&Path)) -> Self {
        Self {
            point: Some(point),
            unmount,
        }
    }

    fn point(&self) -> &Path {
        self.point.as_ref().expect("armed bpffs guard")
    }
}

impl Drop for BpffsGuard {
    fn drop(&mut self) {
        if let Some(point) = self.point.take() {
            (self.unmount)(&point);
        }
    }
}

/// Publish a fresh ticket control (limit set, counters zero, no reset).
fn fresh_control() -> [u8; 40] {
    let mut control = [0u8; 40];
    put_u64(&mut control, 0, TICKET_LIMIT);
    control
}

/// N12 birth accounting: `task_newtask` fires system-wide for every
/// fork/clone without `CLONE_THREAD` -- including the fixture runner
/// process the driver spawns for the phase itself. Each such birth
/// spends one ticket; only target calls admit.
fn fork_birth_tickets(spent: u64, children: u64) -> u64 {
    spent + children + 1
}

/// N12 saturation accounting: at quota the runner's own birth also
/// refuses with QUOTA, so `unavailable` grows by calls plus one.
fn quota_unavailable_after(before: u64, calls: u64) -> u64 {
    before + calls + 1
}

/// N4 second-bank tables budget: plan's per-element 88xLIMIT+72xLIMIT
/// plus buckets 2x16xLIMIT, within the plan's +-5% fdinfo-vs-computed
/// rule. Newer kernels report buckets+htab+locks in fdinfo memlock
/// via htab_map_mem_usage (kernel/bpf/hashtab.c); 5.15 reports the
/// static footprint via bpf_map_memory_footprint (kernel/bpf/syscall.c),
/// far under this budget.
fn n4_second_bank_tables_budget() -> u64 {
    n4_second_bank_tables_figure() * 105 / 100
}

/// Ambient births during a fork window: observed ticket delta minus
/// the test-owned births (children + runner). The birth hook
/// (`p11_bank_birth_a` via system-wide `task_newtask`) spends one
/// ticket per non-thread birth, including ambient forks. Returns None
/// if observed is short (a test-owned birth failed to spend, not
/// ambient): the caller must stop with a named message, never a
/// count mismatch.
fn ambient_births(observed_delta: u64, test_owned: u64) -> Option<u64> {
    observed_delta.checked_sub(test_owned)
}

/// N7 ledger with counted burns: admitted plus task-storage creation
/// failures (tickets burned without admission, e.g. under host load)
/// must equal the fixture's ledger calls. Mirrors N6's
/// successful+burned; the N7 cell has no birth hook, so ambient
/// forks cannot spend tickets there.
fn n7_ledger_with_burns(admitted: u64, create_failures: u64) -> u64 {
    admitted + create_failures
}

/// Counted admission failures behind one bank account: every
/// enter-core refusal lands in exactly one bucket, so admitted plus
/// this sum equals the fixture's ledger calls.
fn counted_admission_failures(account: &BankAccount) -> u64 {
    account.cookie_failures
        + account.seed_failures
        + account.start_present
        + account.start_insert_failures
}

/// Conservation over one bank's account values: every ledger call was
/// admitted or landed in a counted failure bucket. Refuses an
/// uncounted shortfall ("silent admission loss"); accepts an exact
/// count and a fully-counted shortfall.
fn admission_conserved(account: &BankAccount, calls: u64) -> bool {
    account.admitted + counted_admission_failures(account) == calls
}

/// N6/N7 ledger with every counted burn: admitted plus the control
/// task-storage creation failures plus the per-cause account buckets
/// (cookie failures ride the control word in these cells, so the
/// account buckets counted here are seed, present and insert). A
/// ticket burned in any counted bucket is reported, not lost.
fn ledger_with_all_burns(admitted: u64, create_failures: u64, account: &BankAccount) -> u64 {
    n7_ledger_with_burns(admitted, create_failures)
        + account.seed_failures
        + account.start_present
        + account.start_insert_failures
}

/// Conservation over one bank's ticket control: every issued ticket
/// was admitted or burned in a counted bucket. Exact: an over-count
/// fails closed like a shortfall.
fn tickets_conserved(account: &BankAccount, control: &BankControl) -> bool {
    ledger_with_all_burns(account.admitted, control.create_failures, account) == control.next_ticket
}

/// Quiescence for a bank checkpoint: nothing live and every ticket
/// accounted for. Reported burns do not block quiescence; a stuck
/// live ref or an uncounted shortfall never quiesces.
fn bank_quiescent(account: &BankAccount, control: &BankControl) -> bool {
    account.live == 0 && tickets_conserved(account, control)
}

/// Bounded quiescence poll over fresh control/account reads. A
/// healthy bank is quiescent on the first read (every workload task
/// is reaped before the checkpoint), so the deadline only fires on a
/// stuck live ref or an uncounted shortfall. Returns the final reads
/// and whether they were quiescent; the checkpoint asserts exactly
/// on the final reads, so a loss fails after the deadline instead of
/// passing through the wait.
/// Poll step between quiescence reads.
const QUIESCE_POLL_STEP: Duration = Duration::from_millis(10);

fn poll_bank_until_quiescent(
    mut read: impl FnMut() -> (BankAccount, BankControl),
    deadline: Duration,
) -> ((BankAccount, BankControl), bool) {
    let start = Instant::now();
    loop {
        let reads = read();
        if bank_quiescent(&reads.0, &reads.1) {
            return (reads, true);
        }
        if start.elapsed() >= deadline {
            return (reads, false);
        }
        std::thread::sleep(QUIESCE_POLL_STEP);
    }
}

/// Running kernel release for the per-kernel proof verdicts (the N2,
/// N4 and N8 class lines), read the way the doctor reads it.
fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|raw| raw.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

/// N2 verifier-count gate outcome: check the count against the gates,
/// or record the root as explicitly load-only (5.15 only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum N2Gate {
    Check(u32),
    LoadOnly,
}

/// N2 verifier-count gate: a present count is always checked; an
/// absent count is explicitly load-only on kernels without
/// `verified_insns` (5.15) and a named failure everywhere else. An
/// unparsable release fails closed. Never a silent pass.
///
/// The verifier stats log would carry the processed count on 5.15,
/// but the proof loader cannot return a successful load's log: the
/// patched aya drops it on success (LoadError carries it only on
/// failure). Plumbing it would change production loader code, so
/// 5.15 roots stay explicitly load-only.
fn n2_count_gate(
    root: &str,
    verified_insns: Option<u32>,
    kernel_release: &str,
) -> Result<N2Gate, String> {
    match verified_insns {
        Some(processed) => Ok(N2Gate::Check(processed)),
        None if kernel_has_verified_insns(kernel_release) => Err(format!(
            "N2 {root}: kernel {kernel_release} provides verified_insns but the load returned no count"
        )),
        None => Ok(N2Gate::LoadOnly),
    }
}

/// Whether the running kernel provides `verified_insns` in program
/// info (added in 5.16; the patched aya documents the boundary). An
/// unparsable release claims the field, so an absent count fails
/// closed instead of passing as load-only.
fn kernel_has_verified_insns(release: &str) -> bool {
    match crate::doctor::parse_major_minor(release) {
        Some(version) => version >= (5, 16),
        None => true,
    }
}

/// N8 verdict class from the running kernel: the product's multi
/// functional probe decides, never a version check. Probe success
/// (uprobe_multi kernels) means exactly 40,000 admitted with zero
/// counted failures; probe failure (older kernels) keeps
/// conservation with per-cause buckets.
fn n8_requires_exact_count(multi_possible: bool) -> bool {
    multi_possible
}

/// N8 capacity rule: a failure in a capacity cause -- the bank map
/// full at its declared worst case -- fails named on every kernel.
/// Two signals: a START insert refused with E2BIG (the START map is
/// full; N8 holds at most 4 live rows), and ticket saturation at the
/// 262,144 limit with any counted failure on that bank (the per-bank
/// maps are full, so every refusal there is plausibly capacity; the
/// seed errno is unrecorded, hence fail-closed). The START errno is
/// last-writer under concurrent failures, exact at observed rates.
fn n8_capacity_failure(
    bank: &str,
    phase: &str,
    account: &BankAccount,
    control: &BankControl,
) -> Option<String> {
    if account.start_insert_failures > 0
        && account.start_insert_errno as i64 == -(libc::E2BIG as i64)
    {
        return Some(format!(
            "N8 {phase} bank {bank} capacity: START insert refused with E2BIG ({} failures, bank map full at declared worst case)",
            account.start_insert_failures
        ));
    }
    if control.next_ticket >= TICKET_LIMIT && counted_admission_failures(account) > 0 {
        return Some(format!(
            "N8 {phase} bank {bank} capacity: tickets saturated at {TICKET_LIMIT} with {} counted failures (bank map full at declared worst case)",
            counted_admission_failures(account)
        ));
    }
    None
}

/// N5 fixed numbers (plan row N5: quiet lane, same tree dispatcher
/// off/on, 1 and 4 threads, 5 runs x 1M completed controlled calls;
/// any miss is FAIL, not a retune).
pub(crate) const N5_CALLS_PER_RUN: u64 = 1_000_000;
pub(crate) const N5_RUNS_PER_LEG: usize = 5;
pub(crate) const N5_ADDED_BUDGET_NS: f64 = 250.0;
pub(crate) const N5_PCT_BUDGET: f64 = 15.0;

/// Nanoseconds per completed call for one N5 run.
fn n5_ns_per_call(elapsed_ns: u64, calls: u64) -> f64 {
    elapsed_ns as f64 / calls as f64
}

/// Median of per-run values. Even counts average the two middles;
/// empty input has no median.
fn n5_median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid])
    } else {
        Some((sorted[mid - 1] + sorted[mid]) / 2.0)
    }
}

/// Spread (min, max) of per-run values; empty input has no spread.
fn n5_spread(values: &[f64]) -> Option<(f64, f64)> {
    if values.is_empty() {
        return None;
    }
    let mut min = values[0];
    let mut max = values[0];
    for &value in &values[1..] {
        min = min.min(value);
        max = max.max(value);
    }
    Some((min, max))
}

/// Added dispatcher cost for one run: dispatcher-on minus
/// dispatcher-off. Negative values are scheduling noise, not errors.
fn n5_added(dispatch_on_ns: f64, dispatch_off_ns: f64) -> f64 {
    dispatch_on_ns - dispatch_off_ns
}

/// Added cost as a percentage of the traced per-call cost for one
/// run. None when the traced baseline is not positive: no
/// denominator, no ratio, and the cell fails closed.
fn n5_run_pct(untraced_ns: f64, traced_ns: f64, dispatch_on_ns: f64) -> Option<f64> {
    let traced = traced_ns - untraced_ns;
    if traced <= 0.0 {
        return None;
    }
    Some(n5_added(dispatch_on_ns, traced_ns) * 100.0 / traced)
}

/// Completeness for one traced N5 run: the programs must report
/// exactly the calls made, with nothing live, faulted, refused or
/// extra-ticketed. Err names the first mismatch; the cell fails the
/// run (never a timing from an incomplete run).
fn n5_check_counts(
    made: u64,
    account: &BankAccount,
    control: &BankControl,
    expected_tickets: u64,
) -> Result<(), String> {
    if account.admitted != made {
        return Err(format!(
            "admitted={} != {made} calls made",
            account.admitted
        ));
    }
    if account.completed != made {
        return Err(format!(
            "completed={} != {made} calls made",
            account.completed
        ));
    }
    if account.live != 0 {
        return Err(format!("live={} (accepted-but-uncounted)", account.live));
    }
    if account.faults != 0 {
        return Err(format!("faults={}", account.faults));
    }
    let failures = counted_admission_failures(account);
    if failures != 0 {
        return Err(format!(
            "counted admission failures={failures} (cookie={} seed={} present={} insert={})",
            account.cookie_failures,
            account.seed_failures,
            account.start_present,
            account.start_insert_failures
        ));
    }
    if control.next_ticket != expected_tickets {
        return Err(format!(
            "next_ticket={} != {expected_tickets} expected tickets",
            control.next_ticket
        ));
    }
    Ok(())
}

/// N5 verdict for one thread count: medians and spreads plus
/// PASS/FAIL. Pass needs median added within budget AND median
/// percentage within budget; empty inputs never pass.
#[derive(Debug, Clone, Copy)]
pub(crate) struct N5Verdict {
    pub median_added_ns: f64,
    pub min_added_ns: f64,
    pub max_added_ns: f64,
    pub median_pct: f64,
    pub min_pct: f64,
    pub max_pct: f64,
    /// Independent 250 ns diagnostic, including without a denominator.
    pub absolute_pass: bool,
    /// Full qualification: both the absolute and measured percentage gates.
    pub pass: bool,
}

fn n5_verdict(added_ns: &[f64], pct: &[f64]) -> N5Verdict {
    let median_added_ns = n5_median(added_ns).unwrap_or(f64::NAN);
    let (min_added_ns, max_added_ns) = n5_spread(added_ns).unwrap_or((f64::NAN, f64::NAN));
    let median_pct = n5_median(pct).unwrap_or(f64::NAN);
    let (min_pct, max_pct) = n5_spread(pct).unwrap_or((f64::NAN, f64::NAN));
    // Both gates are inclusive, but nonfinite measurements cannot
    // qualify, including negative overflow of the percentage ratio.
    let absolute_pass = median_added_ns.is_finite() && median_added_ns <= N5_ADDED_BUDGET_NS;
    let pass = absolute_pass && median_pct.is_finite() && median_pct <= N5_PCT_BUDGET;
    N5Verdict {
        median_added_ns,
        min_added_ns,
        max_added_ns,
        median_pct,
        min_pct,
        max_pct,
        absolute_pass,
        pass,
    }
}

/// A missing percentage gate cannot be reported as a full N5 PASS.
fn n5_verdict_label(verdict: &N5Verdict) -> &'static str {
    if !verdict.median_added_ns.is_finite() || !verdict.median_pct.is_finite() {
        "UNQUALIFIED"
    } else if verdict.pass {
        "PASS"
    } else {
        "FAIL"
    }
}
