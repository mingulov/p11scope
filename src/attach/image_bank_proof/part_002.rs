
/// N5 workload for a thread count: 1M completed calls per run. Only
/// 1 and 4 threads exist (the plan fixes both); anything else is
/// None. The 4-thread mode reuses the N8 barrier handshake with
/// stdin null (EOF releases each thread after HALF): the one mid-run
/// barrier is a leg-independent additive term that cancels in the
/// leg differences.
fn n5_workload_args(threads: u64) -> Option<Vec<String>> {
    match threads {
        1 => Some(vec!["call".to_string(), N5_CALLS_PER_RUN.to_string()]),
        4 => Some(vec![
            "threads".to_string(),
            "4".to_string(),
            (N5_CALLS_PER_RUN / 4).to_string(),
        ]),
        _ => None,
    }
}

/// Whole-nanosecond wall time for one N5 run.
fn n5_elapsed_ns(elapsed: Duration) -> u64 {
    elapsed.as_secs() * 1_000_000_000 + u64::from(elapsed.subsec_nanos())
}

/// `BANK_SELECT` value size: the flip word (bank, incarnation) plus the
/// fixed per-slot incarnation each bank entry stamps (never the flip
/// word's incarnation, which a later flip can move under an admission).
const BANK_SELECT_SIZE: usize = 32;

/// Seed-failure status every enter core returns
/// (`BANK_FAIL_SEED, 0, COOKIE_STATUS_ZERO_CELL` in
/// `crates/ebpf/native/image_bank_proof.c`, `COOKIE_STATUS_ZERO_CELL =
/// 8` in `crates/ebpf/native/image_identity.h`). Recorded in every
/// admission-failure evidence line.
pub(crate) const SEED_FAILURE_STATUS: u32 = 8;

/// Production traced per-call cost inputs (ns/call) for the N5 15%
/// denominator, one per measured thread count, from the
/// `scripts/bench-count-overhead.sh` method (observed minus
/// unobserved on the `mt_count` workload) on the same host and
/// window. Absent or unparsable input leaves the percentage
/// not-computed; the independent 250 ns diagnostic is still reported,
/// but the full N5 cell remains unqualified.
pub(crate) const N5_PRODUCTION_ENV_1: &str = "P11_BANK_N5_PRODUCTION_NS_1";
pub(crate) const N5_PRODUCTION_ENV_4: &str = "P11_BANK_N5_PRODUCTION_NS_4";

/// In-flight N8 fixture shape (`inflight <threads> <calls>`): every
/// thread makes this many warmup calls before the STARTED barrier
/// (all deterministically pre-flip), then `INFLIGHT_CALLS` free
/// calls while the controller cuts. Each phase runs
/// `INFLIGHT_THREADS` threads.
pub(crate) const INFLIGHT_WARMUP: u64 = 100;
pub(crate) const INFLIGHT_CALLS: u64 = 10000;
pub(crate) const INFLIGHT_THREADS: u64 = 4;

/// One in-flight phase total: threads times warmup plus free calls.
fn inflight_total_calls(threads: u64) -> u64 {
    threads * (INFLIGHT_WARMUP + INFLIGHT_CALLS)
}

/// Fresh `BANK_SELECT` value: the flip word plus fixed words.
fn select_value(bank: u64, incarnation: u64, fixed: [u64; 2]) -> [u8; BANK_SELECT_SIZE] {
    let mut value = [0u8; BANK_SELECT_SIZE];
    put_u64(&mut value, 0, bank);
    put_u64(&mut value, 8, incarnation);
    put_u64(&mut value, 16, fixed[0]);
    put_u64(&mut value, 24, fixed[1]);
    value
}

/// Flip word update: replace bank and incarnation, preserve the
/// fixed per-slot incarnations.
fn flip_select_word(
    current: &[u8; BANK_SELECT_SIZE],
    bank: u64,
    incarnation: u64,
) -> [u8; BANK_SELECT_SIZE] {
    let mut next = *current;
    put_u64(&mut next, 0, bank);
    put_u64(&mut next, 8, incarnation);
    next
}

/// Prepare update: set one slot's fixed incarnation, preserve the
/// flip word and the other slot.
fn set_fixed_word(
    current: &[u8; BANK_SELECT_SIZE],
    slot: u32,
    incarnation: u64,
) -> [u8; BANK_SELECT_SIZE] {
    let mut next = *current;
    put_u64(&mut next, 16 + slot as usize * 8, incarnation);
    next
}

/// Next incarnation: past every incarnation any slot has carried (no
/// identity reuse by construction).
fn next_incarnation(seen: &[u64; 2]) -> u64 {
    seen[0].max(seen[1]) + 1
}

/// Admission closed-zero for one bank: its gate drained (no
/// selected-but-unadmitted call outstanding), nothing live, no START
/// rows. Every in-flight call holds at least one of the three, so a
/// bank reading all three is reclaimable.
fn closed_zero_admission(live: u64, start_rows: usize, gate: u64) -> bool {
    gate == 0 && live == 0 && start_rows == 0
}

/// Fresh-bank admission check: on a fresh, under-capacity bank any
/// seed, present or insert failure fails the cell by name (burns
/// stay only for the causes the row allows: task-storage creation
/// failures through the control word). The seed arm names the
/// `SEED_FAILURE_STATUS` code the enter cores return.
fn fresh_bank_admission_clean(bank: &str, account: &BankAccount) -> Result<(), String> {
    if account.seed_failures != 0 {
        return Err(format!(
            "bank {bank} fresh under-capacity bank seeded {} failures (status ZERO_CELL={})",
            account.seed_failures, SEED_FAILURE_STATUS
        ));
    }
    if account.start_present != 0 {
        return Err(format!(
            "bank {bank} fresh under-capacity bank refused {} present START rows",
            account.start_present
        ));
    }
    if account.start_insert_failures != 0 {
        return Err(format!(
            "bank {bank} fresh under-capacity bank failed {} START inserts (errno {})",
            account.start_insert_failures, account.start_insert_errno as i64
        ));
    }
    Ok(())
}

/// N5 percentage over the production traced per-call cost: added
/// dispatcher ns per call divided by the production input. None
/// when the production input is not positive: no denominator, no
/// ratio, and the cell reports pct not-computed.
fn n5_run_pct_production(added_ns: f64, production_ns: f64) -> Option<f64> {
    if production_ns <= 0.0 {
        return None;
    }
    Some(added_ns * 100.0 / production_ns)
}

/// N5 verdict without a production input: medians and spreads plus
/// the independent 250 ns diagnostic. The pct fields are NaN, so
/// this result can never pass full N5 qualification.
fn n5_verdict_ns_only(added_ns: &[f64]) -> N5Verdict {
    let median_added_ns = n5_median(added_ns).unwrap_or(f64::NAN);
    let (min_added_ns, max_added_ns) = n5_spread(added_ns).unwrap_or((f64::NAN, f64::NAN));
    // Invalid or absent measurements cannot pass the absolute diagnostic.
    let absolute_pass = median_added_ns.is_finite() && median_added_ns <= N5_ADDED_BUDGET_NS;
    N5Verdict {
        median_added_ns,
        min_added_ns,
        max_added_ns,
        median_pct: f64::NAN,
        min_pct: f64::NAN,
        max_pct: f64::NAN,
        absolute_pass,
        pass: false,
    }
}

/// Parse one production-cost input: a positive finite ns/call
/// number, else None (missing, unparsable, non-positive or
/// non-finite input never gates the percentage).
fn n5_production_ns(var: Option<&str>) -> Option<f64> {
    let value: f64 = var?.trim().parse().ok()?;
    if value.is_finite() && value > 0.0 {
        Some(value)
    } else {
        None
    }
}

/// N4 computed second-bank tables figure: per-element 88xLIMIT +
/// 72xLIMIT plus buckets 2x16xLIMIT = 192xLIMIT (50,331,648 at the
/// 262,144 ticket budget).
fn n4_second_bank_tables_figure() -> u64 {
    88 * TICKET_LIMIT + 72 * TICKET_LIMIT + 2 * 16 * TICKET_LIMIT
}

/// N4 second-bank tables floor: 95% of the computed figure.
fn n4_second_bank_tables_floor() -> u64 {
    n4_second_bank_tables_figure() * 95 / 100
}

/// N4 tables band: the measured second-bank tables must fall within
/// +-5% of the computed figure.
fn n4_tables_within_band(measured: u64) -> bool {
    let floor = n4_second_bank_tables_floor();
    let budget = n4_second_bank_tables_budget();
    floor <= measured && measured <= budget
}

/// Whether the kernel's fdinfo reports htab usage for maps (6.6+,
/// the kernels with measured E3 evidence). 5.15 reports the static
/// footprint; the unmeasured 6.1 and unparsable releases stay
/// upper-only with the note (the upper bound is still a real gate).
fn kernel_reports_htab_usage(release: &str) -> bool {
    matches!(
        crate::doctor::parse_major_minor(release),
        Some(version) if version >= (6, 6)
    )
}

/// File offset of `want` in the fixture ELF for multi links, which
/// attach by offset, not symbol. Translates st_value via its section
/// (`st_value - sh_addr + sh_offset`), the same translation patched
/// aya uses for `Symbol` points (`symbol_translated_address` over
/// `Dynamic | Executable` in `programs/uprobe.rs`).
fn fixture_symbol_file_offset(path: &Path, want: &str) -> anyhow::Result<u64> {
    let bytes = std::fs::read(path)?;
    anyhow::ensure!(bytes.len() >= 64, "fixture too small for ELF64");
    anyhow::ensure!(&bytes[0..4] == b"\x7fELF", "not an ELF object");
    let shoff = u64_at_le(&bytes, 40) as usize;
    let shentsize = u16_at(&bytes, 58) as usize;
    let shnum = u16_at(&bytes, 60) as usize;
    let mut symtab = None;
    let mut strtab = None;
    for index in 0..shnum {
        let at = shoff + index * shentsize;
        if u32_at_le(&bytes, at + 4) == 2 {
            symtab = Some((
                u64_at_le(&bytes, at + 24) as usize,
                u64_at_le(&bytes, at + 32) as usize,
            ));
            let link = u32_at_le(&bytes, at + 40) as usize;
            let str_at = shoff + link * shentsize;
            strtab = Some((
                u64_at_le(&bytes, str_at + 24) as usize,
                u64_at_le(&bytes, str_at + 32) as usize,
            ));
        }
    }
    let (sym_off, sym_size) = symtab.ok_or_else(|| anyhow::anyhow!("fixture has no symtab"))?;
    let (str_off, str_size) = strtab.ok_or_else(|| anyhow::anyhow!("symtab links no strtab"))?;
    let mut at = sym_off;
    while at + 24 <= sym_off + sym_size {
        let name_at = u32_at_le(&bytes, at) as usize;
        let end = bytes[str_off + name_at..str_off + str_size]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(0);
        let name = String::from_utf8_lossy(&bytes[str_off + name_at..str_off + name_at + end]);
        if name == want {
            let shndx = u16_at(&bytes, at + 6) as usize;
            let value = u64_at_le(&bytes, at + 8);
            anyhow::ensure!(shndx < shnum, "symbol section out of range");
            let sec_at = shoff + shndx * shentsize;
            let sh_addr = u64_at_le(&bytes, sec_at + 16);
            let sh_offset = u64_at_le(&bytes, sec_at + 24);
            return value
                .checked_sub(sh_addr)
                .and_then(|rel| rel.checked_add(sh_offset))
                .ok_or_else(|| anyhow::anyhow!("symbol address not in its section"));
        }
        at += 24;
    }
    anyhow::bail!("fixture has no {want} symbol")
}

/// `CLOCK_MONOTONIC` in nanoseconds (the `bpf_ktime_get_ns` clock).
fn monotonic_ns() -> anyhow::Result<u64> {
    let mut spec = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime with a valid out-pointer.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut spec) };
    anyhow::ensure!(rc == 0, "clock_gettime failed");
    Ok(spec.tv_sec as u64 * 1_000_000_000 + spec.tv_nsec as u64)
}

/// Run the fixture to completion, capturing stdout (stdin null: the
/// `threads` mode releases itself on EOF after its barrier). Shared
/// by `run_simple` and the untraced N5 leg so every leg times the
/// same spawn path.
fn run_fixture_once(fixture: &Path, args: &[&str]) -> anyhow::Result<std::process::Output> {
    Ok(Command::new(fixture)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

/// The cfg(test) proof driver: loads, maps, attachments and workload runs.
pub(crate) struct BankProofDriver {
    pub dir: PathBuf,
    pub fixture: PathBuf,
    /// Loads by role key (`shared` owns select/gate/arrays in every cell).
    pub loads: HashMap<String, BankLoad>,
    pub slot_state: [SlotState; 2],
    pub slot_load: [Option<String>; 2],
    pub slot_inc: [u64; 2],
    pub query_loaded: HashSet<String>,
    bpffs: Option<BpffsGuard>,
    bank_seq: u64,
    /// Live multi links (raw `BPF_LINK_CREATE` fds outside aya's link
    /// table, kept alive for the cell; dropping detaches).
    multi_links: Vec<OwnedFd>,
    /// The attach backend this driver serves. Chosen at setup; every
    /// slot-root load and every owner-array install in this driver
    /// uses this backend's attach type, so each program array keeps
    /// one expected attach type per map instance (CVE-2025-40123).
    backend: Backend,
}

/// Kernel objects owned by one bank load: `(name, id)` pairs for the
/// load-private maps and the slot's bank programs. See
/// [`BankProofDriver::bank_load_objects`].
pub struct BankLoadObjects {
    pub maps: Vec<(String, u32)>,
    pub progs: Vec<(String, u32)>,
}

/// Watched objects still present in a live-id set, by name and id.
fn lingering_ids(watched: &[(String, u32)], live: &HashSet<u32>) -> Vec<(String, u32)> {
    watched
        .iter()
        .filter(|(_, id)| live.contains(id))
        .cloned()
        .collect()
}

/// Live map or program IDs through `GET_NEXT_ID` only, never
/// `GET_FD_BY_ID`: the walk reads the kernel object registry
/// without acquiring any object reference (same pattern as the
/// inventory activation tests). The reclaim watch must observe a
/// dying load without opening it: FD-opening enumeration during
/// teardown grace strands the load-private program arrays.
fn live_ids(command: aya_obj::generated::bpf_cmd) -> anyhow::Result<HashSet<u32>> {
    let mut live = HashSet::new();
    let mut id = 0u32;
    loop {
        let mut attr = [id, 0, 0];
        // SAFETY: bpf(2) GET_NEXT_ID with a 3-word id/next/flags attr.
        let result = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                command as u32,
                &mut attr,
                std::mem::size_of::<[u32; 3]>(),
            )
        };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                break;
            }
            return Err(error.into());
        }
        anyhow::ensure!(attr[1] > attr[0], "GET_NEXT_ID made no progress");
        id = attr[1];
        live.insert(id);
    }
    Ok(live)
}
