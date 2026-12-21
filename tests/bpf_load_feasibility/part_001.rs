
/// Objects measured, in product-load order: Detailed, then the counter
/// flavors, then the two Inventory flavors. The journal object is not a
/// production capture object and is out of scope for this lane.
fn measured_objects() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("detailed", p11scope::EBPF_OBJECT),
        ("counter-counts", p11scope::EBPF_COUNTER_COUNTS_OBJECT),
        (
            "counter-timestamps",
            p11scope::EBPF_COUNTER_TIMESTAMPS_OBJECT,
        ),
        ("counter-latency", p11scope::EBPF_COUNTER_LATENCY_OBJECT),
        ("inventory", p11scope::EBPF_INVENTORY_OBJECT),
        ("inventory-callers", p11scope::EBPF_INVENTORY_CALLERS_OBJECT),
    ]
}

fn require_root(cell: &str) {
    // SAFETY: geteuid only reads this process's effective user identity.
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "{cell}: root owns the BPF load lane"
    );
}

fn fd_count() -> usize {
    fs::read_dir("/proc/self/fd")
        .map(|entries| entries.count())
        .unwrap_or(0)
}

fn rss_kb() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")
                    .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
            })
        })
        .unwrap_or(0)
}

/// Sysctl exposing verifier-stats collection; cells toggle it 0→1→0.
const BPF_STATS_SYSCTL: &str = "/proc/sys/kernel/bpf_stats_enabled";

fn read_sysctl(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_string())
}

fn write_sysctl(path: &str, value: &str) -> std::io::Result<()> {
    fs::write(path, value)?;
    Ok(())
}

fn bpf_stats_enabled() -> Option<String> {
    read_sysctl(BPF_STATS_SYSCTL)
}

/// RAII owner of the 0→1 stats toggle: enables at construction and
/// restores the prior value on drop — including on panic — so a
/// mid-cell failure cannot leak collection on for other lanes.
struct StatsGuard {
    path: String,
    restore: Option<String>,
}

impl StatsGuard {
    fn engage() -> Self {
        Self::engage_at(BPF_STATS_SYSCTL)
    }

    fn engage_at(path: &str) -> Self {
        let before = read_sysctl(path);
        if before.as_deref() == Some("0") {
            write_sysctl(path, "1").expect("enable bpf_stats for verified_insns");
            Self {
                path: path.to_string(),
                restore: before,
            }
        } else {
            Self {
                path: path.to_string(),
                restore: None,
            }
        }
    }
}

impl Drop for StatsGuard {
    fn drop(&mut self) {
        if let Some(prior) = self.restore.take() {
            let _ = write_sysctl(&self.path, &prior);
        }
    }
}

fn kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Sysctl releasing page cache; the write is system-wide.
const DROP_CACHES_SYSCTL: &str = "/proc/sys/vm/drop_caches";

/// Opt-in for the system-wide page-cache drop; exclusive windows only.
const DROP_CACHES_ENV: &str = "P11SCOPE_FEASIBILITY_DROP_CACHES";

/// Attempt the cold-load precondition: drop page cache (including the
/// cached `/sys/kernel/btf/vmlinux` blob) so trial 0 is cache-cold —
/// but only with explicit opt-in, since the write is system-wide.
/// Returns the cold method label actually achieved.
fn drop_caches_for_cold() -> &'static str {
    drop_caches_for_cold_at(DROP_CACHES_SYSCTL)
}

fn drop_caches_for_cold_at(path: &str) -> &'static str {
    if std::env::var(DROP_CACHES_ENV).as_deref() != Ok("1") {
        return "fresh-process-first-trial";
    }
    match fs::write(path, "3") {
        Ok(()) => "drop_caches",
        Err(_) => "fresh-process-first-trial",
    }
}

fn trial_count(default: usize) -> usize {
    std::env::var("P11SCOPE_FEASIBILITY_TRIALS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value >= 1)
        .unwrap_or(default)
}

fn run_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}", std::process::id())
}

struct Sink {
    file: Option<fs::File>,
}

impl Sink {
    fn open(cell: &str) -> Self {
        let file = std::env::var_os("P11SCOPE_FEASIBILITY_OUT").and_then(|dir| {
            let path = std::path::Path::new(&dir).join(format!("{cell}.jsonl"));
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .ok()
        });
        Self { file }
    }

    fn row(&mut self, value: &serde_json::Value) {
        let line = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
        println!("{line}");
        if let Some(file) = self.file.as_mut() {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Verifier stats for one loaded program, read through
/// `BPF_OBJ_GET_INFO_BY_FD` on the program fd. The kernel fills a prefix
/// of the info struct; `id` (offset 4), `load_time` (offset 40) and
/// `verified_insns` (offset 216, valid only with bpf_stats_enabled) are
/// stable early fields, so a zeroed oversized buffer is sufficient and
/// version-tolerant. Returns `(id, load_time_boot_ns, verified_insns)`.
fn prog_info_stats(fd: RawFd) -> Option<(u32, u64, Option<u32>)> {
    // BPF_OBJ_GET_INFO_BY_FD, linux/bpf.h enum bpf_cmd (15); this libc
    // does not export the constant.
    const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
    const INFO_LEN: usize = 4096;
    const OFF_ID: usize = 4;
    const OFF_LOAD_TIME: usize = 40;
    const OFF_VERIFIED_INSNS: usize = 216;
    #[repr(C)]
    struct InfoAttr {
        bpf_fd: u32,
        info_len: u32,
        info: u64,
    }
    let mut info = vec![0u8; INFO_LEN];
    let attr = InfoAttr {
        bpf_fd: fd as u32,
        info_len: INFO_LEN as u32,
        info: info.as_mut_ptr() as u64,
    };
    // SAFETY: bpf() with BPF_OBJ_GET_INFO_BY_FD reads the attr and writes
    // at most INFO_LEN bytes into the caller-owned buffer.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET_INFO_BY_FD,
            &attr as *const InfoAttr,
            std::mem::size_of::<InfoAttr>(),
        )
    };
    if ret != 0 {
        return None;
    }
    let id = u32::from_ne_bytes(info[OFF_ID..OFF_ID + 4].try_into().ok()?);
    let load_time = u64::from_ne_bytes(info[OFF_LOAD_TIME..OFF_LOAD_TIME + 8].try_into().ok()?);
    let verified = u32::from_ne_bytes(
        info[OFF_VERIFIED_INSNS..OFF_VERIFIED_INSNS + 4]
            .try_into()
            .ok()?,
    );
    let stats_on = bpf_stats_enabled().as_deref() != Some("0");
    Some((id, load_time, stats_on.then_some(verified)))
}

/// (program, section) pairs of one object, sorted by name. The section
/// drives the loader choice, mirroring the product's per-step loaders.
fn program_sections(bytes: &[u8]) -> Vec<(String, aya_obj::ProgramSection)> {
    let object = aya_obj::Object::parse(bytes).expect("embedded object must parse");
    let mut programs: Vec<(String, aya_obj::ProgramSection)> = object
        .programs
        .iter()
        .map(|(name, program)| (name.clone(), program.section.clone()))
        .collect();
    programs.sort_by(|left, right| left.0.cmp(&right.0));
    assert!(!programs.is_empty(), "embedded object must carry programs");
    programs
}

/// Attach targets for the non-uprobe programs, mirroring the product's
/// loaders: the instance hooks (`src/attach/instance.rs`
/// `INSTANCE_PROGRAMS`), the task iterators
/// (`src/attach/image_query.rs`, `src/attach/selected_detailed.rs`
/// `load_bootstrap`, `src/attach/selected_detailed/baseline.rs`, all
/// `load("task", btf)`), the BTF tracepoint (`src/attach.rs`
/// `LoadProgram`, `load("task_newtask", btf)`).
/// `p11_selected_cgroup_migrate` ships in the Detailed object but has no
/// load call in product code at this revision; the harness loads it as
/// fentry/cgroup_migrate so the object is priced whole, and labels it.
fn attach_target(name: &str) -> &'static str {
    match name {
        "p11_inst_vma_map" => "uprobe_mmap",
        "p11_inst_vma_unmap" => "uprobe_munmap",
        "p11_inst_vma_copy" => "copy_vma",
        "p11_image_exec_release" => "exec_mm_release",
        "p11_selected_cgroup_migrate" => "cgroup_migrate",
        "p11_image_query" | "p11_selected_bootstrap" | "p11_inventory_image_baseline" => "task",
        "task_newtask" => "task_newtask",
        other => panic!("no harness attach target for program {other}"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    Single,
    Multi,
}

impl Variant {
    fn label(self) -> &'static str {
        match self {
            Variant::Single => "single",
            Variant::Multi => "multi",
        }
    }
}

struct LoadRow {
    name: String,
    wall: Duration,
    prog_id: u32,
    verified_insns: Option<u32>,
}

/// Load one program the way the product does, dispatched on its real
/// section: uprobes in the requested single/multi variant, raw
/// tracepoints, BTF tracepoints, fentry/fexit hooks and task iterators
/// with their product attach targets. Times the single `BPF_PROG_LOAD`
/// this issues; never attaches. An unknown section fails loud.
fn load_program_timed(
    ebpf: &mut aya::Ebpf,
    name: &str,
    section: &aya_obj::ProgramSection,
    variant: Variant,
    btf: &aya::Btf,
) -> LoadRow {
    use aya_obj::ProgramSection::*;
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let start = Instant::now();
    match section {
        UProbe { .. } | URetProbe { .. } => {
            let prog: &mut aya::programs::UProbe = ebpf
                .program_mut(name)
                .unwrap_or_else(|| panic!("program {name} missing from object"))
                .try_into()
                .unwrap_or_else(|error| panic!("program {name} is not a uprobe: {error}"));
            match variant {
                Variant::Single => prog
                    .load()
                    .unwrap_or_else(|error| panic!("loading {name} (single): {error}")),
                Variant::Multi => prog
                    .load_multi()
                    .unwrap_or_else(|error| panic!("loading {name} (multi): {error}")),
            }
        }
        RawTracePoint => {
            let prog: &mut aya::programs::RawTracePoint = ebpf
                .program_mut(name)
                .unwrap_or_else(|| panic!("program {name} missing from object"))
                .try_into()
                .unwrap_or_else(|error| panic!("program {name} is not a raw tracepoint: {error}"));
            prog.load()
                .unwrap_or_else(|error| panic!("loading raw {name}: {error}"));
        }
        BtfTracePoint => {
            let prog: &mut aya::programs::BtfTracePoint = ebpf
                .program_mut(name)
                .unwrap_or_else(|| panic!("program {name} missing from object"))
                .try_into()
                .unwrap_or_else(|error| panic!("program {name} is not a BTF tracepoint: {error}"));
            let target = attach_target(name);
            prog.load(target, btf)
                .unwrap_or_else(|error| panic!("loading BTF {name} on {target}: {error}"));
        }
        FEntry { .. } => {
            let prog: &mut aya::programs::FEntry = ebpf
                .program_mut(name)
                .unwrap_or_else(|| panic!("program {name} missing from object"))
                .try_into()
                .unwrap_or_else(|error| panic!("program {name} is not an fentry: {error}"));
            let target = attach_target(name);
            prog.load(target, btf)
                .unwrap_or_else(|error| panic!("loading fentry {name} on {target}: {error}"));
        }
        FExit { .. } => {
            let prog: &mut aya::programs::FExit = ebpf
                .program_mut(name)
                .unwrap_or_else(|| panic!("program {name} missing from object"))
                .try_into()
                .unwrap_or_else(|error| panic!("program {name} is not an fexit: {error}"));
            let target = attach_target(name);
            prog.load(target, btf)
                .unwrap_or_else(|error| panic!("loading fexit {name} on {target}: {error}"));
        }
        Iter { .. } => {
            let prog: &mut aya::programs::Iter = ebpf
                .program_mut(name)
                .unwrap_or_else(|| panic!("program {name} missing from object"))
                .try_into()
                .unwrap_or_else(|error| panic!("program {name} is not an iter: {error}"));
            let target = attach_target(name);
            prog.load(target, btf)
                .unwrap_or_else(|error| panic!("loading iter {name} on {target}: {error}"));
        }
        other => panic!("no harness loader for section {other:?} (program {name}"),
    }
    let wall = start.elapsed();
    let fd: RawFd = ebpf
        .program(name)
        .unwrap_or_else(|| panic!("just-loaded program {name} missing"))
        .fd()
        .unwrap_or_else(|error| panic!("loaded program {name} carries no fd: {error}"))
        .as_fd()
        .as_raw_fd();
    let (prog_id, _load_time, verified_insns) = prog_info_stats(fd).unwrap_or((0, 0, None));
    LoadRow {
        name: name.to_string(),
        wall,
        prog_id,
        verified_insns,
    }
}

/// Whether the single/multi variant distinction applies (uprobes only).
fn is_uprobe_section(section: &aya_obj::ProgramSection) -> bool {
    matches!(
        section,
        aya_obj::ProgramSection::UProbe { .. } | aya_obj::ProgramSection::URetProbe { .. }
    )
}

fn load_object_maps(bytes: &[u8], btf: &aya::Btf) -> (aya::Ebpf, Duration) {
    let start = Instant::now();
    let ebpf = aya::EbpfLoader::new()
        .btf(Some(btf))
        .allow_unsupported_maps()
        .load(bytes)
        .expect("maps/object load must succeed for measurement");
    (ebpf, start.elapsed())
}

/// Root runs the per-program load matrix: every production object,
/// program by program, in single and multi variants, 10 paired trials
/// (trial 0 cache-cold, the rest warm). Records wall time per
/// `BPF_PROG_LOAD` plus the verifier-reported processed instructions
/// where the kernel exposes them. Nothing is attached or retained.
#[test]
#[ignore = "privileged: per-program BPF load cost matrix; run as root with --ignored --test-threads=1"]
fn per_program_load_times() {
    const CELL: &str = "per_program_load_times";
    require_root(CELL);
    let trials = trial_count(10);
    let id = run_id();
    let kernel = kernel_release();
    let mut sink = Sink::open(CELL);
    let _stats = StatsGuard::engage();
    let stats_label = bpf_stats_enabled().unwrap_or_else(|| "?".to_string());

    let btf_start = Instant::now();
    let btf = aya::Btf::from_sys_fs().expect("host vmlinux BTF must load");
    let btf_wall = btf_start.elapsed();
    sink.row(&serde_json::json!({
        "cell": CELL, "run_id": id, "kernel": kernel,
        "bpf_stats_enabled": stats_label, "phase": "btf",
        "wall_ns": btf_wall.as_nanos() as u64,
    }));

    let mut totals: BTreeMap<(String, String), u128> = BTreeMap::new();
    let mut counts: BTreeMap<(String, String), u64> = BTreeMap::new();
    for (object_label, bytes) in measured_objects() {
        if bytes.is_empty() {
            sink.row(&serde_json::json!({
                "cell": CELL, "run_id": id, "kernel": kernel,
                "object": object_label, "skipped": "empty-embedded-object",
            }));
            println!("{CELL}: object {object_label}: SKIPPED (empty embedded object)");
            continue;
        }
        let programs = program_sections(bytes);
        println!("{CELL}: object {object_label}: {} programs", programs.len());
        for (name, section) in &programs {
            println!("{CELL}: object {object_label}: program {name} section {section:?}");
        }
        let cold_method = drop_caches_for_cold();
        for trial in 0..trials {
            let cold = trial == 0;
            // Alternate the variant order across trials so map/BTF warmth
            // cannot systematically favor one variant.
            let order = if trial % 2 == 0 {
                [Variant::Single, Variant::Multi]
            } else {
                [Variant::Multi, Variant::Single]
            };
            for variant in order {
                let (mut ebpf, maps_wall) = load_object_maps(bytes, &btf);
                sink.row(&serde_json::json!({
                    "cell": CELL, "run_id": id, "kernel": kernel,
                    "bpf_stats_enabled": stats_label, "object": object_label,
                    "trial": trial, "cold": cold, "cold_method": cold_method,
                    "variant": variant.label(), "phase": "maps",
                    "wall_ns": maps_wall.as_nanos() as u64,
                }));
                for (name, section) in &programs {
                    // Non-uprobe programs have no multi form; they load
                    // once per trial, on the single pass.
                    if !is_uprobe_section(section) && variant == Variant::Multi {
                        continue;
                    }
                    let row = load_program_timed(&mut ebpf, name, section, variant, &btf);
                    *totals
                        .entry((object_label.to_string(), name.clone()))
                        .or_default() += row.wall.as_nanos();
                    *counts
                        .entry((object_label.to_string(), name.clone()))
                        .or_default() += 1;
                    sink.row(&serde_json::json!({
                        "cell": CELL, "run_id": id, "kernel": kernel,
                        "bpf_stats_enabled": stats_label, "object": object_label,
                        "trial": trial, "cold": cold, "cold_method": cold_method,
                        "variant": variant.label(), "phase": "program",
                        "name": row.name, "section": format!("{section:?}"),
                        "wall_ns": row.wall.as_nanos() as u64,
                        "prog_id": row.prog_id, "verified_insns": row.verified_insns,
                    }));
                }
                // Programs and maps close here; nothing is attached.
            }
        }
    }
    println!("{CELL}: mean load wall per program over {trials} trials (both variants):");
    let mut means: Vec<(String, String, f64)> = totals
        .iter()
        .map(|((object, name), total)| {
            let count = counts
                .get(&(object.clone(), name.clone()))
                .copied()
                .unwrap_or(1)
                .max(1);
            (
                object.clone(),
                name.clone(),
                *total as f64 / count as f64 / 1_000_000.0,
            )
        })
        .collect();
    means.sort_by(|left, right| {
        right
            .2
            .partial_cmp(&left.2)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    for (object, name, mean_ms) in means {
        println!("{CELL}:   {object}/{name}: {mean_ms:.1} ms mean");
    }
}

/// Env var naming a `per_program_load_times.jsonl` whose warm means
/// deal the parallel partition on THIS host; unset keeps the
/// dev-host 7.0 const order with a loud warning.
const BASELINE_ENV: &str = "P11SCOPE_FEASIBILITY_BASELINE";

/// Warm per-program mean walls (ns) in the parallel configuration
/// plus the warm maps mean (ns), parsed from a baseline JSONL.
#[derive(Debug)]
struct BaselineCosts {
    programs: BTreeMap<String, f64>,
    maps_mean_ns: f64,
}

fn mean_ns(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len().max(1) as f64
}

/// Warm means for one object from a per-program JSONL: per-program
/// walls in the exact parallel configuration (multi variant where the
/// matrix measured one, else single) plus the maps mean. Cold trials
/// and other objects/cells are excluded; a malformed line or a
/// missing warm section fails loud.
fn baseline_program_costs(path: &str, object: &str) -> Result<BaselineCosts, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("read {path}: {error}"))?;
    let mut program_walls: BTreeMap<(String, String), Vec<f64>> = BTreeMap::new();
    let mut maps_walls: Vec<f64> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row: serde_json::Value = serde_json::from_str(line)
            .map_err(|error| format!("{path} line {}: bad JSON: {error}", index + 1))?;
        let cell = row.get("cell").and_then(serde_json::Value::as_str);
        let row_object = row.get("object").and_then(serde_json::Value::as_str);
        if cell != Some("per_program_load_times") || row_object != Some(object) {
            continue;
        }
        if row.get("cold").and_then(serde_json::Value::as_bool) != Some(false) {
            continue;
        }
        let wall = row
            .get("wall_ns")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0);
        match row.get("phase").and_then(serde_json::Value::as_str) {
            Some("maps") => maps_walls.push(wall),
            Some("program") => {
                let name = row
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| format!("{path} line {}: program row lacks name", index + 1))?;
                let variant = row
                    .get("variant")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        format!("{path} line {}: program row lacks variant", index + 1)
                    })?;
                program_walls
                    .entry((name.to_string(), variant.to_string()))
                    .or_default()
                    .push(wall);
            }
            _ => {}
        }
    }
    if maps_walls.is_empty() {
        return Err(format!("{path}: no warm maps rows for {object}"));
    }
    let mut names = BTreeSet::new();
    for (name, _) in program_walls.keys() {
        names.insert(name.clone());
    }
    let mut programs = BTreeMap::new();
    for name in names {
        let walls = program_walls
            .get(&(name.clone(), "multi".to_string()))
            .or_else(|| program_walls.get(&(name.clone(), "single".to_string())))
            .ok_or_else(|| format!("{path}: program {name} has no warm rows"))?;
        programs.insert(name, mean_ns(walls));
    }
    Ok(BaselineCosts {
        programs,
        maps_mean_ns: mean_ns(&maps_walls),
    })
}

/// Descending-cost deal order over exactly the embedded program set;
/// fails loud on drift either way (baseline missing a program, or
/// naming one the object no longer ships).
fn order_by_cost(
    costs: &BTreeMap<String, f64>,
    expected: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let mut missing: Vec<&str> = expected
        .iter()
        .filter(|name| !costs.contains_key(*name))
        .map(String::as_str)
        .collect();
    missing.sort_unstable();
    if !missing.is_empty() {
        return Err(format!("baseline lacks programs: {}", missing.join(", ")));
    }
    let mut unknown: Vec<&str> = costs
        .keys()
        .filter(|name| !expected.contains(*name))
        .map(String::as_str)
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return Err(format!(
            "baseline has unknown programs: {}",
            unknown.join(", ")
        ));
    }
    let mut order: Vec<String> = expected.iter().cloned().collect();
    order.sort_by(|left, right| {
        costs[right]
            .partial_cmp(&costs[left])
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok(order)
}

/// Round-robin deal over descending cost (LPT): keeps worker sums
/// balanced without stacking the heavy programs on one worker.
fn deal_round_robin(order: &[String], workers: usize) -> Vec<Vec<String>> {
    let mut parts: Vec<Vec<String>> = vec![Vec::new(); workers];
    for (index, name) in order.iter().enumerate() {
        parts[index % workers].push(name.clone());
    }
    parts
}

impl BaselineCosts {
    /// Full serial load in the parallel configuration: program walls
    /// plus one maps/object creation (BTF excluded — workers parse it
    /// before the barrier, so the parallel wall never contains it).
    fn serial_reference_ns(&self) -> f64 {
        self.programs.values().sum::<f64>() + self.maps_mean_ns
    }
}

/// Honest speedup of one parallel trial: serial reference over
/// parallel wall — how much faster than today's serial load.
fn honest_speedup(serial_reference_ns: u64, parallel_wall: Duration) -> f64 {
    Duration::from_nanos(serial_reference_ns).as_secs_f64()
        / parallel_wall.as_secs_f64().max(f64::EPSILON)
}

/// Overlap ratio: contended per-program sum over parallel wall. The
/// per-program walls inflate under contention, so this measures
/// overlap-ignoring-inflation — NOT a speedup claim.
fn overlap_ratio(serial_sum: Duration, parallel_wall: Duration) -> f64 {
    serial_sum.as_secs_f64() / parallel_wall.as_secs_f64().max(f64::EPSILON)
}

/// Max/min worker program-cost-sum ratio; `None` when a worker sum is
/// zero (no numeric costs, or a degenerate empty worker).
fn worker_balance(parts: &[Vec<String>], costs: &BTreeMap<String, f64>) -> Option<f64> {
    let sums: Vec<f64> = parts
        .iter()
        .map(|part| {
            part.iter()
                .map(|name| costs.get(name).copied().unwrap_or(0.0))
                .sum()
        })
        .collect();
    let max = sums.iter().cloned().fold(0.0, f64::max);
    let min = sums.iter().cloned().fold(f64::INFINITY, f64::min);
    if min > 0.0 { Some(max / min) } else { None }
}

/// One worker's loaded program: name, section, variant, load wall,
// program id, verifier-reported processed insns.
type WorkerRow = (String, String, &'static str, Duration, u32, Option<u32>);

struct WorkerOutcome {
    rows: Vec<WorkerRow>,
    maps_wall: Duration,
    btf_wall: Duration,
    wall: Duration,
}
