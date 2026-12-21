
impl Drop for BankProofDriver {
    fn drop(&mut self) {
        drop(self.bpffs.take());
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A fixture child with a line-oriented control handshake. Reads time out
/// after 30 seconds so a stuck cell fails loudly instead of hanging.
pub(crate) struct ControlledChild {
    pub child: Child,
    pub stdin: Option<ChildStdin>,
    stdout: std::process::ChildStdout,
    pending: Vec<u8>,
}

impl ControlledChild {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn read_line(&mut self, want: &str) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        let fd = self.stdout.as_raw_fd();
        loop {
            if let Some(pos) = self.pending.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.pending.drain(..=pos).collect();
                let text = String::from_utf8_lossy(&line);
                anyhow::ensure!(
                    text.trim_end() == want,
                    "fixture said {text:?}, wanted {want:?}"
                );
                return Ok(());
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .map(|left| left.as_millis().min(30_000) as libc::c_int)
                .unwrap_or(0);
            anyhow::ensure!(remaining > 0, "timed out waiting for fixture line {want:?}");
            let mut poll_fd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll(2) on a live pipe fd with a valid out-struct.
            let ready = unsafe { libc::poll(&mut poll_fd, 1, remaining) };
            anyhow::ensure!(ready >= 0, "polling fixture stdout failed");
            if ready == 0 {
                continue;
            }
            let mut chunk = [0u8; 1024];
            let read = self.stdout.read(&mut chunk)?;
            anyhow::ensure!(read > 0, "fixture stdout closed waiting for {want:?}");
            self.pending.extend_from_slice(&chunk[..read]);
        }
    }

    pub fn release(&mut self) -> anyhow::Result<()> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("fixture control stdin already closed"))?;
        stdin.write_all(b"go\n")?;
        stdin.flush()?;
        Ok(())
    }

    pub fn finish(mut self) -> anyhow::Result<std::process::Output> {
        drop(self.stdin.take());
        let mut stderr = Vec::new();
        if let Some(mut pipe) = self.child.stderr.take() {
            let _ = pipe.read_to_end(&mut stderr);
        }
        let mut stdout = std::mem::take(&mut self.pending);
        let _ = self.stdout.read_to_end(&mut stdout);
        let status = self.child.wait()?;
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    }
}

impl Drop for ControlledChild {
    fn drop(&mut self) {
        drop(self.stdin.take());
        match self.child.try_wait() {
            // try_wait reaps an exited child or returns its cached status.
            // In particular, finish already waited: never signal that PID.
            Ok(Some(_)) => return,
            Ok(None) => {
                if let Err(error) = self.child.kill() {
                    let _ = writeln!(
                        std::io::stderr(),
                        "killing owned fixture child {} failed: {error}",
                        self.child.id()
                    );
                }
            }
            Err(error) => {
                // An unknown status does not authorize a PID-based signal.
                let _ = writeln!(
                    std::io::stderr(),
                    "checking owned fixture child {} failed: {error}",
                    self.child.id()
                );
            }
        }
        if let Err(error) = self.child.wait() {
            let _ = writeln!(
                std::io::stderr(),
                "reaping owned fixture child {} failed: {error}",
                self.child.id()
            );
        }
    }
}

/// Verifier outcome for one root load.
pub(crate) struct RootStats {
    pub name: String,
    pub loaded: bool,
    /// Kernel-impossible (no verifier log, errno-level refusal).
    pub impossible: bool,
    pub reason: String,
    pub verified_insns: Option<u32>,
    pub xlated_len: Option<u32>,
}

/// Verifier-log excerpt for a refusal line: the last 60 lines carry
/// the reason; the head is disassembly context and stays out of the N1
/// line. Short logs pass through whole.
fn verifier_tail(log: &str) -> String {
    let lines: Vec<&str> = log.lines().collect();
    let skip = lines.len().saturating_sub(60);
    lines[skip..].join("\n")
}

/// Classify a load failure: kernel-impossible (empty verifier log with
/// an errno-level refusal: unknown attach type on old kernels) versus a
/// genuine verifier refusal (log present). Never a silent skip.
fn classify_load_error(error: &aya::programs::ProgramError) -> (bool, String) {
    if let aya::programs::ProgramError::LoadError {
        io_error,
        verifier_log,
    } = error
    {
        let log = verifier_log.to_string();
        let errno = io_error.raw_os_error().unwrap_or(-1);
        if log.trim().is_empty() && matches!(errno, 22 | 38 | 95) {
            return (
                true,
                format!("kernel-impossible errno={errno} ({io_error})"),
            );
        }
        let excerpt = verifier_tail(&log);
        return (false, format!("verifier refused errno={errno}: {excerpt}"));
    }
    (false, format!("load failed: {error}"))
}

fn load_one_root(bpf: &mut aya::Ebpf, name: &str, multi: bool) -> anyhow::Result<RootStats> {
    let btf;
    let loaded = match name {
        "p11_bank_disp_birth" | "p11_bank_birth_a" | "p11_bank_birth_b" => {
            let probe: &mut aya::programs::BtfTracePoint = bpf
                .program_mut(name)
                .ok_or_else(|| anyhow::anyhow!("no such program"))?
                .try_into()?;
            btf = aya::Btf::from_sys_fs()?;
            probe.load("task_newtask", &btf)
        }
        "p11_bank_exec_cover" => {
            let probe: &mut aya::programs::FEntry = bpf
                .program_mut(name)
                .ok_or_else(|| anyhow::anyhow!("no such program"))?
                .try_into()?;
            btf = aya::Btf::from_sys_fs()?;
            probe.load("exec_mm_release", &btf)
        }
        "p11_bank_query_cover" => {
            let probe: &mut aya::programs::Iter = bpf
                .program_mut(name)
                .ok_or_else(|| anyhow::anyhow!("no such program"))?
                .try_into()?;
            btf = aya::Btf::from_sys_fs()?;
            probe.load("task", &btf)
        }
        _ => {
            let probe: &mut aya::programs::UProbe = bpf
                .program_mut(name)
                .ok_or_else(|| anyhow::anyhow!("no such program"))?
                .try_into()?;
            if multi {
                probe.load_multi()
            } else {
                probe.load()
            }
        }
    };
    match loaded {
        Ok(()) => {
            let info = bpf
                .program(name)
                .ok_or_else(|| anyhow::anyhow!("no such program"))?
                .info()?;
            Ok(RootStats {
                name: name.to_string(),
                loaded: true,
                impossible: false,
                reason: "loaded".to_string(),
                verified_insns: info.verified_instruction_count(),
                xlated_len: info.size_translated(),
            })
        }
        Err(error) => {
            let (impossible, reason) = classify_load_error(&error);
            Ok(RootStats {
                name: name.to_string(),
                loaded: false,
                impossible,
                reason,
                verified_insns: None,
                xlated_len: None,
            })
        }
    }
}

/// Static frame-depth upper bound per program: the deepest r10-relative
/// access plus one word, summed over the program and every transitively
/// reachable callee. Sound (the verifier's liveness can only come in
/// under it); load success independently proves the 512-byte ceiling.
/// Callee edges resolve through the real call relocations, and the proof
/// edge shape is asserted for every bank function (silence included, so
/// the pins cannot pass vacuously): each dispatcher root calls exactly
/// the scalar select core (the argument-free release core folds into the
/// root, its frame merging into the measured root frame), each slot and
/// return root calls exactly its core, the reference root is fully
/// inlined, and the only other callees anywhere are the compiler's
/// `memset`. An outlined helper outside that shape fails loudly instead
/// of silently escaping the sum.
fn stack_depths(bytes: &[u8]) -> anyhow::Result<HashMap<String, u32>> {
    let object = aya_obj::Object::parse(bytes)?;
    let mut own: HashMap<String, u32> = HashMap::new();
    for function in object.functions.values() {
        let mut depth = 0u32;
        for insn in &function.instructions {
            let class = insn.code & 7;
            if matches!(class, 0..=3)
                && (insn.dst_reg() == 10 || insn.src_reg() == 10)
                && insn.off < 0
            {
                depth = depth.max((-insn.off as u32) + 8);
            }
        }
        own.insert(function.name.clone(), depth);
    }
    let edges = call_edges(bytes)?;
    let mut callers: Vec<&str> = own
        .keys()
        .filter(|name| name.starts_with("p11_bank_"))
        .map(String::as_str)
        .collect();
    callers.sort_unstable();
    for caller in callers {
        let expected: &[&str] = match caller {
            "p11_bank_disp_enter" | "p11_bank_disp_enter_multi" => &["p11_bank_select"],
            "p11_bank_entry_a" => &["p11_bank_enter_a"],
            "p11_bank_entry_b" => &["p11_bank_enter_b"],
            "p11_bank_return" => &["p11_bank_complete"],
            _ => &[],
        };
        let mut actual: Vec<_> = edges
            .get(caller)
            .map(|callees| {
                callees
                    .iter()
                    .map(String::as_str)
                    .filter(|callee| *callee != "memset")
                    .collect()
            })
            .unwrap_or_default();
        actual.sort_unstable();
        anyhow::ensure!(
            actual == expected,
            "{caller} calls {:?}, expected {expected:?}",
            edges.get(caller).cloned().unwrap_or_default()
        );
    }
    let mut depths = HashMap::new();
    for name in object.programs.keys() {
        let mut depth = own.get(name).copied().unwrap_or(0);
        let mut seen = std::collections::HashSet::new();
        let mut pending: Vec<String> = edges.get(name).cloned().unwrap_or_default();
        while let Some(callee) = pending.pop() {
            if !seen.insert(callee.clone()) {
                continue;
            }
            depth += own.get(&callee).copied().unwrap_or(0);
            pending.extend(edges.get(&callee).cloned().unwrap_or_default());
        }
        depths.insert(name.clone(), depth);
    }
    Ok(depths)
}

fn u16_at(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(bytes[off..off + 2].try_into().expect("u16 field"))
}

fn u32_at_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().expect("u32 field"))
}

fn u64_at_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().expect("u64 field"))
}

/// Caller -> callee names through kind-10 call relocations (minimal ELF64
/// parse: symtab plus REL sections only).
fn call_edges(bytes: &[u8]) -> anyhow::Result<HashMap<String, Vec<String>>> {
    anyhow::ensure!(bytes.len() >= 64, "object too small for ELF64");
    anyhow::ensure!(&bytes[0..4] == b"\x7fELF", "not an ELF object");
    let shoff = u64_at_le(bytes, 40) as usize;
    let shentsize = u16_at(bytes, 58) as usize;
    let shnum = u16_at(bytes, 60) as usize;
    anyhow::ensure!(shentsize == 64, "unexpected section header size");
    let header = |index: usize| -> (u32, u32, usize, usize) {
        let at = shoff + index * shentsize;
        (
            u32_at_le(bytes, at),
            u32_at_le(bytes, at + 4),
            u64_at_le(bytes, at + 24) as usize,
            u64_at_le(bytes, at + 32) as usize,
        )
    };
    let mut symtab = None;
    for index in 0..shnum {
        let (_, kind, off, size) = header(index);
        if kind == 2 {
            symtab = Some((off, size));
        }
    }
    let (sym_off, sym_size) = symtab.expect("object has a symtab");
    let mut symbols: Vec<(String, u8, u16, u64, u64)> = Vec::new();
    // Symbol names resolve through the strtab linked from the symtab.
    let mut strtab = None;
    for index in 0..shnum {
        let at = shoff + index * shentsize;
        if u32_at_le(bytes, at + 4) == 2 {
            let link = u32_at_le(bytes, at + 40) as usize;
            let (_, _, off, size) = header(link);
            strtab = Some((off, size));
        }
    }
    let (str_off, str_size) = strtab.expect("symtab links a strtab");
    let symbol_name = |at: usize| -> String {
        let end = bytes[str_off + at..str_off + str_size]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(0);
        String::from_utf8_lossy(&bytes[str_off + at..str_off + at + end]).into_owned()
    };
    let mut at = sym_off;
    while at + 24 <= sym_off + sym_size {
        let name = symbol_name(u32_at_le(bytes, at) as usize);
        symbols.push((
            name,
            bytes[at + 4],
            u16_at(bytes, at + 6),
            u64_at_le(bytes, at + 8),
            u64_at_le(bytes, at + 16),
        ));
        at += 24;
    }
    // Function span by (section, offset) so call sites map to callers.
    let mut functions: Vec<(String, u16, u64, u64)> = Vec::new();
    for (name, info, section, value, size) in &symbols {
        if info & 15 == 2 && *size > 0 && !name.is_empty() {
            functions.push((name.clone(), *section, *value, *value + *size));
        }
    }
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();
    for index in 0..shnum {
        let row = shoff + index * shentsize;
        if u32_at_le(bytes, row + 4) != 9 {
            continue;
        }
        let target_section = u32_at_le(bytes, row + 44) as u16;
        let (_, _, off, size) = header(index);
        let mut pos = off;
        while pos + 16 <= off + size {
            let offset = u64_at_le(bytes, pos);
            let info = u64_at_le(bytes, pos + 8);
            let kind = (info & 0xffff_ffff) as u32;
            let sym = (info >> 32) as usize;
            pos += 16;
            if kind != 10 || sym >= symbols.len() {
                continue;
            }
            let callee = symbols[sym].0.clone();
            if callee.is_empty() {
                continue;
            }
            for (caller, section, start, end) in &functions {
                if *section == target_section && offset >= *start && offset < *end {
                    edges
                        .entry(caller.clone())
                        .or_default()
                        .push(callee.clone());
                    break;
                }
            }
        }
    }
    Ok(edges)
}

/// Function -> referenced map names through kind-1 data relocations
/// (minimal ELF64 parse: section headers plus symtab/strtab, mirroring
/// `call_edges` and the Python object's `map_at`). Each BPF `ld64`
/// map reference relocates against its map symbol; the instruction's
/// 64-bit immediate is the addend into that symbol (zero for the Rust
/// `maps` variables). A reference that does not resolve to exactly
/// one `maps`/`.maps` object is recorded as a `!`-prefixed marker
/// so the census tests fail on it loudly instead of dropping it.
fn map_edges(bytes: &[u8]) -> anyhow::Result<HashMap<String, Vec<String>>> {
    anyhow::ensure!(bytes.len() >= 64, "object too small for ELF64");
    anyhow::ensure!(&bytes[0..4] == b"\x7fELF", "not an ELF object");
    let shoff = u64_at_le(bytes, 40) as usize;
    let shentsize = u16_at(bytes, 58) as usize;
    let shnum = u16_at(bytes, 60) as usize;
    let shstrndx = u16_at(bytes, 62) as usize;
    anyhow::ensure!(shentsize == 64, "unexpected section header size");
    anyhow::ensure!(shstrndx < shnum, "no section name table");
    // (name offset, kind, file offset, size, link, info).
    let header = |index: usize| -> (usize, u32, usize, usize, usize, u32) {
        let at = shoff + index * shentsize;
        (
            u32_at_le(bytes, at) as usize,
            u32_at_le(bytes, at + 4),
            u64_at_le(bytes, at + 24) as usize,
            u64_at_le(bytes, at + 32) as usize,
            u32_at_le(bytes, at + 40) as usize,
            u32_at_le(bytes, at + 44),
        )
    };
    let (_, _, shstr_off, shstr_size, _, _) = header(shstrndx);
    let section_name = |index: usize| -> String {
        let (name_at, _, _, _, _, _) = header(index);
        let end = bytes[shstr_off + name_at..shstr_off + shstr_size]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(0);
        String::from_utf8_lossy(&bytes[shstr_off + name_at..shstr_off + name_at + end]).into_owned()
    };
    let mut symtab_index = None;
    for index in 0..shnum {
        let (_, kind, _, _, _, _) = header(index);
        if kind == 2 {
            symtab_index = Some(index);
        }
    }
    let symtab_index = symtab_index.expect("object has a symtab");
    let (_, _, sym_off, sym_size, sym_link, _) = header(symtab_index);
    let (_, _, str_off, str_size, _, _) = header(sym_link);
    let symbol_name = |at: usize| -> String {
        let end = bytes[str_off + at..str_off + str_size]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(0);
        String::from_utf8_lossy(&bytes[str_off + at..str_off + at + end]).into_owned()
    };
    // (name, type, section, value, size).
    let mut symbols: Vec<(String, u8, u16, u64, u64)> = Vec::new();
    let mut at = sym_off;
    while at + 24 <= sym_off + sym_size {
        symbols.push((
            symbol_name(u32_at_le(bytes, at) as usize),
            bytes[at + 4],
            u16_at(bytes, at + 6),
            u64_at_le(bytes, at + 8),
            u64_at_le(bytes, at + 16),
        ));
        at += 24;
    }
    // Function span by (section, offset) so reference sites map to owners.
    let mut functions: Vec<(String, u16, u64, u64)> = Vec::new();
    for (name, info, section, value, size) in &symbols {
        if info & 15 == 2 && *size > 0 && !name.is_empty() {
            functions.push((name.clone(), *section, *value, *value + *size));
        }
    }
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();
    for index in 0..shnum {
        let (_, kind, off, size, link, info) = header(index);
        if kind != 9 {
            continue;
        }
        anyhow::ensure!(
            link == symtab_index,
            "relocation table links a second symtab"
        );
        let target_section = info as u16;
        let (_, _, target_off, target_size, _, _) = header(target_section as usize);
        let mut pos = off;
        while pos + 16 <= off + size {
            let offset = u64_at_le(bytes, pos);
            let reloc = u64_at_le(bytes, pos + 8);
            let rel_kind = (reloc & 0xffff_ffff) as u32;
            let sym = (reloc >> 32) as usize;
            pos += 16;
            if rel_kind != 1 || sym >= symbols.len() {
                continue;
            }
            let (target_name, target_info, target_sym_section, target_value, _) =
                symbols[sym].clone();
            let site = target_off + offset as usize;
            let reference = if target_info & 15 != 1 && target_info & 15 != 3
                || site + 16 > target_off + target_size
            {
                format!("!bad-data-reloc:{target_name}")
            } else {
                let low = u32_at_le(bytes, site + 4) as u64;
                let high = u32_at_le(bytes, site + 12) as u64;
                let addend = (high << 32) | low;
                let found: Vec<String> = symbols
                    .iter()
                    .filter(|(_, info, section, value, _)| {
                        info & 15 == 1
                            && *section == target_sym_section
                            && *value == target_value + addend
                    })
                    .map(|(name, _, _, _, _)| name.clone())
                    .collect();
                if found.len() != 1 {
                    format!("!unresolved:{target_name}+{addend}")
                } else if section_name(target_sym_section as usize) != "maps"
                    && section_name(target_sym_section as usize) != ".maps"
                {
                    format!("!nonmap:{}", found[0])
                } else {
                    found[0].clone()
                }
            };
            for (caller, section, start, end) in &functions {
                if *section == target_section && offset >= *start && offset < *end {
                    edges
                        .entry(caller.clone())
                        .or_default()
                        .push(reference.clone());
                    break;
                }
            }
        }
    }
    Ok(edges)
}

/// Names of the program-array maps in the object (Rust `maps` and BTF
/// `.maps` alike), read from the map definitions rather than the
/// references, so a new array joins the attach-type census unasked.
fn program_array_maps(bytes: &[u8]) -> anyhow::Result<HashSet<String>> {
    let object = aya_obj::Object::parse(bytes)?;
    Ok(object
        .maps
        .iter()
        .filter(|(_, map)| {
            map.map_type() == aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_PROG_ARRAY as u32
        })
        .map(|(name, _)| name.clone())
        .collect())
}

/// One traced N5 run: ns/call with the final reads.
struct N5TracedRun {
    ns_per_call: f64,
    elapsed_ns: u64,
    account: BankAccount,
    control: BankControl,
}

/// One untraced N5 run: ns/call only (no programs, no counts).
struct N5UntracedRun {
    ns_per_call: f64,
    elapsed_ns: u64,
}

/// One traced N5 run (legs b/c): the driver is attached already; run
/// the workload, wait for live-zero, check completeness, then time.
/// Any incomplete run is an error (never a timing from an
/// incomplete run). N5 uses slot 0 only (setup installs A, no cut).
fn n5_run_traced(
    driver: &BankProofDriver,
    args: &[&str],
    label: &str,
) -> anyhow::Result<N5TracedRun> {
    let start = Instant::now();
    let output = driver.run_simple(args)?;
    let elapsed_ns = n5_elapsed_ns(start.elapsed());
    anyhow::ensure!(
        output.status.success(),
        "{label}: fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    anyhow::ensure!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line == "DONE"),
        "{label}: fixture printed no DONE"
    );
    let account = n5_poll_live_zero(driver, 0, Duration::from_secs(30))?;
    let control = driver.control(0)?;
    n5_check_counts(N5_CALLS_PER_RUN, &account, &control, 1)
        .map_err(|reason| anyhow::anyhow!("{label}: invalid run ({reason})"))?;
    Ok(N5TracedRun {
        ns_per_call: n5_ns_per_call(elapsed_ns, N5_CALLS_PER_RUN),
        elapsed_ns,
        account,
        control,
    })
}

/// One untraced N5 run (leg a): no BPF anywhere, just the workload.
/// A failed fixture or a missing DONE is an error.
fn n5_run_untraced(tag: &str, args: &[&str]) -> anyhow::Result<N5UntracedRun> {
    let dir = cell_dir(tag)?;
    let fixture = compile_fixture(&dir)?;
    let start = Instant::now();
    let output = run_fixture_once(&fixture, args)?;
    let elapsed_ns = n5_elapsed_ns(start.elapsed());
    anyhow::ensure!(
        output.status.success(),
        "N5 leg a: fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    anyhow::ensure!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line == "DONE"),
        "N5 leg a: fixture printed no DONE"
    );
    let _ = std::fs::remove_dir_all(&dir);
    Ok(N5UntracedRun {
        ns_per_call: n5_ns_per_call(elapsed_ns, N5_CALLS_PER_RUN),
        elapsed_ns,
    })
}

/// Bounded live-zero poll for N5 checkpoints: at DONE every return
/// ran, so a healthy bank reads live==0 immediately; the deadline
/// only fires on a stuck live ref. N5 cannot reuse bank_quiescent:
/// one leader makes 1M calls, so admitted != next_ticket by design.
fn n5_poll_live_zero(
    driver: &BankProofDriver,
    slot: u32,
    deadline: Duration,
) -> anyhow::Result<BankAccount> {
    let start = Instant::now();
    loop {
        let account = driver.account(slot)?;
        if account.live == 0 {
            return Ok(account);
        }
        anyhow::ensure!(
            start.elapsed() < deadline,
            "N5 live stuck at {}",
            account.live
        );
        std::thread::sleep(QUIESCE_POLL_STEP);
    }
}
