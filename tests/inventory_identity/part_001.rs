fn serial_guard() -> MutexGuard<'static, ()> {
    static GUARD: OnceLock<Mutex<()>> = OnceLock::new();
    GUARD
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Sweep-cell fixture root: `$P11SCOPE_IDENTITY_FIXTURE_DIR/<name>` when
/// the caller pins fixtures to a proof-requiring filesystem, else a fresh
/// `$CARGO_TARGET_TMPDIR/<name>`. Only the per-cell subdir is cleaned.
fn fixture_dir(name: &str) -> PathBuf {
    let dir = match std::env::var_os("P11SCOPE_IDENTITY_FIXTURE_DIR") {
        Some(root) => PathBuf::from(root).join(name),
        None => PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name),
    };
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Whether `dir` lives on btrfs (statfs magic): the proof-requiring
/// filesystem the kernel-positive cell demands for its fixtures.
fn dir_is_btrfs(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: statfs writes the whole struct on success.
    let rc = unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) };
    assert_eq!(rc, 0, "statfs {}", dir.display());
    // SAFETY: success above initialized it.
    let stat = unsafe { stat.assume_init() };
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    let is_btrfs = stat.f_type as u64 == BTRFS_SUPER_MAGIC;
    is_btrfs
}

/// A tempdir the report trust check accepts under any umask.
fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn gcc(dir: &Path, out: &str, source: &Path, args: &[&str], libs: &[&str]) -> PathBuf {
    let bin = dir.join(out);
    let mut cmd = Command::new("gcc");
    cmd.args(args).arg("-o").arg(&bin).arg(source).args(libs);
    assert!(
        cmd.status().unwrap().success(),
        "gcc failed for {out}: {cmd:?}"
    );
    bin
}

fn fixture_source(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

fn matrix_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/discover/tests/fixture/version_matrix.c")
}

/// Kill owned fixture PIDs (reaped by init after the observer exits).
fn kill_pids(pids: &[u32]) {
    for &pid in pids {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    for &pid in pids {
        while std::fs::metadata(format!("/proc/{pid}")).is_ok() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn ready_pid(ready_dir: &Path, name: &str) -> u32 {
    let text = std::fs::read_to_string(ready_dir.join(format!("{name}.ready"))).unwrap();
    text.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// Independent ground truth: executable mappings of `provider` in `pid`
/// from /proc, read without the observer.
fn exec_ranges_for(pid: u32, provider: &Path) -> Vec<(u64, u64)> {
    fixture_ranges_for(pid, provider)
        .into_iter()
        .filter(|range| range.permissions[2] == b'x')
        .map(|range| (range.start, range.end))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FixtureRole {
    H1,
    H2,
    H3,
    Copy,
    DataOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FixtureFileId {
    dev: u64,
    ino: u64,
}

impl FixtureFileId {
    fn from_file(file: &std::fs::File) -> Result<Self, String> {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        Ok(Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        })
    }
}

#[derive(Debug, Clone)]
struct FixtureRange {
    start: u64,
    end: u64,
    file_offset: u64,
    permissions: [u8; 4],
}

fn fixture_ranges_for(pid: u32, provider: &Path) -> Vec<FixtureRange> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    parse_fixture_ranges(&maps, provider).expect("valid independent fixture mappings")
}

fn parse_fixture_ranges(maps: &str, provider: &Path) -> Result<Vec<FixtureRange>, String> {
    let target = provider.to_str().ok_or("non-UTF8 fixture path")?;
    let mut ranges = Vec::new();
    for line in maps.lines() {
        let mut remaining = line;
        let mut fields = [""; 5];
        for field in &mut fields {
            remaining = remaining.trim_start();
            let end = remaining
                .find(char::is_whitespace)
                .unwrap_or(remaining.len());
            *field = &remaining[..end];
            remaining = &remaining[end..];
        }
        if remaining.trim_start() != target {
            continue;
        }
        let (low, high) = fields[0].split_once('-').ok_or("invalid fixture range")?;
        let start = u64::from_str_radix(low, 16).map_err(|_| "invalid fixture range start")?;
        let end = u64::from_str_radix(high, 16).map_err(|_| "invalid fixture range end")?;
        let len = end
            .checked_sub(start)
            .filter(|len| *len > 0)
            .ok_or("empty or reversed fixture range")?;
        let permissions: [u8; 4] = fields[1]
            .as_bytes()
            .try_into()
            .map_err(|_| "invalid fixture permissions")?;
        if !matches!(
            permissions,
            [b'r' | b'-', b'w' | b'-', b'x' | b'-', b'p' | b's']
        ) {
            return Err("invalid fixture permissions".into());
        }
        let file_offset =
            u64::from_str_radix(fields[2], 16).map_err(|_| "invalid fixture file offset")?;
        file_offset
            .checked_add(len)
            .ok_or("fixture file extent overflow")?;
        ranges.push(FixtureRange {
            start,
            end,
            file_offset,
            permissions,
        });
    }
    Ok(ranges)
}

fn callers_for(doc: &Value, pid: u64) -> Vec<&Value> {
    doc["callers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|caller| caller["pid"] == pid)
        .collect()
}

fn module_for(doc: &Value, so_name: &str) -> Value {
    let found: Vec<&Value> = doc["modules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|module| {
            module["paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|path| path.as_str().unwrap().rsplit('/').next().unwrap() == so_name)
        })
        .collect();
    assert_eq!(found.len(), 1, "expected exactly one module for {so_name}");
    found[0].clone()
}

/// Deep-scanned PIDs from the observer's progress lines (independent
/// of the document): `deep-scanning i/n (pid X)...` lines only — swept
/// holders that prove also appear in `admitted (pid X)` lines, which
/// must not count as selected.
fn selected_pids(stderr: &str) -> BTreeSet<u32> {
    let mut selected = BTreeSet::new();
    for line in stderr.lines() {
        if !line.contains("deep-scanning") {
            continue;
        }
        if let Some(rest) = line.split("(pid ").nth(1)
            && let Some(pid) = rest.split(')').next()
            && let Ok(pid) = pid.parse::<u32>()
        {
            selected.insert(pid);
        }
    }
    selected
}

struct BuiltFixtures {
    dir: PathBuf,
    driver: PathBuf,
    dataonly: PathBuf,
    provider: PathBuf,
    copy: PathBuf,
    provider_file: std::fs::File,
    copy_file: std::fs::File,
    provider_id: FixtureFileId,
    copy_id: FixtureFileId,
}

fn build_fixtures(name: &str, minor: u32, so_name: &str) -> BuiltFixtures {
    let dir = fixture_dir(name);
    let driver = gcc(
        &dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let dataonly = gcc(
        &dir,
        "dataonly",
        &fixture_source("identity-dataonly.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &[],
    );
    let minor_flag = format!("-DLEGACY_MINOR={minor}");
    let provider = gcc(
        &dir,
        so_name,
        &matrix_source(),
        &["-shared", "-fPIC", &minor_flag],
        &[],
    );
    let copy = dir.join("id-copy.so");
    std::fs::copy(&provider, &copy).unwrap();
    assert_eq!(
        std::fs::read(&provider).unwrap(),
        std::fs::read(&copy).unwrap(),
        "byte-identical copy"
    );
    assert_ne!(
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&provider).unwrap()),
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&copy).unwrap()),
        "different file"
    );
    let provider_file = std::fs::File::open(&provider).unwrap();
    let copy_file = std::fs::File::open(&copy).unwrap();
    let provider_id = FixtureFileId::from_file(&provider_file).unwrap();
    let copy_id = FixtureFileId::from_file(&copy_file).unwrap();
    assert_ne!(provider_id, copy_id, "distinct held physical files");
    BuiltFixtures {
        dir,
        driver,
        dataonly,
        provider,
        copy,
        provider_file,
        copy_file,
        provider_id,
        copy_id,
    }
}

struct ObserveOutcome {
    doc: Value,
    selected: BTreeSet<u32>,
    holder_pids: Vec<u32>,
    copy_pid: Option<u32>,
    dataonly_pid: Option<u32>,
    /// Independent ground truth per holder: executable provider ranges
    /// from /proc while the holders live (established before coverage).
    holder_ranges: Vec<Vec<(u64, u64)>>,
    role_pids: BTreeMap<FixtureRole, u32>,
    role_ranges: BTreeMap<FixtureRole, Vec<FixtureRange>>,
}

/// One sweep attempt: fresh fixtures under the observer-as-parent
/// helper, ground truth from /proc while holders live, fixtures
/// reaped before returning. Returns `None` when the observer itself
/// fails (the forced-kernel refusal arm inspects that path).
fn attempt_observe(
    fixtures: &BuiltFixtures,
    attempt: &str,
    set: &str,
    observer_args: &[String],
    cap: usize,
    report_dir: &Path,
) -> Option<ObserveOutcome> {
    let ready = fixtures.dir.join(format!("ready-{attempt}"));
    let _ = std::fs::remove_dir_all(&ready);
    let out_file = fixtures.dir.join(format!("out-{attempt}.json"));
    let _ = std::fs::remove_file(&out_file);
    let report = report_dir.join(format!("report-{attempt}.json"));
    let mut args: Vec<String> = observer_args.to_vec();
    // Progress lines are verbose-only since CLI-1, and the selected-pid
    // proof below reads them: full detail is this helper's precondition.
    args.push("-v".to_string());
    args.push("--json".to_string());
    args.push("-o".to_string());
    args.push(report.to_str().unwrap().to_string());
    let mut cmd = Command::new("sh");
    cmd.arg(fixture_source("inventory-identity-observe.sh"))
        .args(&args)
        .env("INV_DRIVER", &fixtures.driver)
        .env("INV_DATAONLY", &fixtures.dataonly)
        .env("INV_SET", set)
        .env("INV_P1", &fixtures.provider)
        .env("INV_COPY", &fixtures.copy)
        .env("INV_READY", &ready)
        .env("INV_OUT", &out_file)
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd.spawn().unwrap().wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    // Fixture PIDs from READY files (observer output plays no role).
    let mut pids = Vec::new();
    let mut holders = Vec::new();
    for name in ["H1", "H2", "H3"] {
        let pid = ready_pid(&ready, name);
        holders.push(pid);
        pids.push(pid);
    }
    let (copy_pid, dataonly_pid) = if set == "sweep" {
        let copy = ready_pid(&ready, "C");
        let data = ready_pid(&ready, "D");
        pids.push(copy);
        pids.push(data);
        (Some(copy), Some(data))
    } else {
        (None, None)
    };
    // Ground truth while holders live (mappings are static sleeps).
    let mut holder_ranges = Vec::new();
    for pid in &holders {
        let ranges = exec_ranges_for(*pid, &fixtures.provider);
        assert!(
            !ranges.is_empty(),
            "holder {pid} maps the provider exec (cap {cap})"
        );
        holder_ranges.push(ranges);
    }
    let mut role_pids = BTreeMap::from([
        (FixtureRole::H1, holders[0]),
        (FixtureRole::H2, holders[1]),
        (FixtureRole::H3, holders[2]),
    ]);
    if let (Some(copy), Some(dataonly)) = (copy_pid, dataonly_pid) {
        role_pids.insert(FixtureRole::Copy, copy);
        role_pids.insert(FixtureRole::DataOnly, dataonly);
    }
    let role_ranges = role_pids
        .iter()
        .map(|(&role, &pid)| {
            let path = if role == FixtureRole::Copy {
                &fixtures.copy
            } else {
                &fixtures.provider
            };
            (role, fixture_ranges_for(pid, path))
        })
        .collect();
    kill_pids(&pids);
    if !output.status.success() {
        // Refusal arm: no document, but the stderr line and the
        // missing sink are the assertions. Stash stderr for them.
        std::fs::write(fixtures.dir.join(format!("refused-{attempt}.txt")), &stderr).unwrap();
        return None;
    }
    assert!(output.stdout.is_empty(), "helper stdout stays empty");
    let stdout = std::fs::read(&out_file).unwrap();
    let file = std::fs::read(&report).unwrap();
    assert_eq!(file, stdout, "stdout and -o bytes agree (cap {cap})");
    let doc: Value = serde_json::from_slice(&file).unwrap();
    let selected = selected_pids(&stderr);
    assert!(
        cap == NO_SCAN_CAP || stderr.contains("process maps (cap "),
        "cap {cap} must force sweep proof"
    );
    Some(ObserveOutcome {
        doc,
        selected,
        holder_pids: holders,
        copy_pid,
        dataonly_pid,
        holder_ranges,
        role_pids,
        role_ranges,
    })
}

/// Ground-truth exec range counts, established from /proc before any
/// coverage claim: every holder maps the provider exec (a zero-range
/// holder would make its edge vacuous), and the same provider through
/// the same loader maps the same count everywhere (measured: 1 per
/// holder on this toolchain). A positive edge proves every caller range
/// or no edge at all (`prove_match` over `is_caller_range`), so each
/// edged holder below covers its whole ground-truth set.
fn ground_truth_range_counts(observed: &ObserveOutcome) -> Vec<usize> {
    let counts: Vec<usize> = observed.holder_ranges.iter().map(Vec::len).collect();
    assert_eq!(
        counts.len(),
        observed.holder_pids.len(),
        "one ground-truth set per holder"
    );
    for (pid, count) in observed.holder_pids.iter().zip(&counts) {
        assert!(*count >= 1, "holder {pid} maps no provider exec range");
    }
    assert!(
        counts.iter().all(|count| *count == counts[0]),
        "uniform provider layout across holders: {counts:?}"
    );
    counts
}

type D4ExecutableRange = (FixtureRole, FixtureFileId, u64, u64, [u8; 4]);

#[derive(Debug)]
struct D4Projection {
    backend: &'static str,
    provider: FixtureFileId,
    edges: BTreeSet<FixtureRole>,
    executable_ranges: Vec<D4ExecutableRange>,
}

// This is an acceptance oracle over public output and independent fixture
// inputs. Its range rows are not a transcript of backend proof verdicts.
fn d4_projection(
    fixtures: &BuiltFixtures,
    observed: Option<&ObserveOutcome>,
    backend: &str,
) -> Result<D4Projection, String> {
    let backend = match backend {
        "userspace" => "userspace",
        "kernel" => "kernel",
        _ => return Err("invalid requested identity backend".into()),
    };
    let observed = observed.ok_or("command refused or failed")?;
    if fixtures.provider_id == fixtures.copy_id
        || FixtureFileId::from_file(&fixtures.provider_file)? != fixtures.provider_id
        || FixtureFileId::from_file(&fixtures.copy_file)? != fixtures.copy_id
    {
        return Err("fixture physical file identity changed or aliases the copy".into());
    }
    let doc = &observed.doc;
    let observation = doc["observation"]
        .as_object()
        .ok_or("missing observation")?;
    let identity = observation
        .get("identity")
        .and_then(Value::as_object)
        .ok_or("missing identity result")?;
    if doc["schema"] != "p11scope/inventory/v1"
        || doc["scope"] != "system"
        || identity.get("backend").and_then(Value::as_str) != Some(backend)
        || identity.get("fallback") != Some(&Value::Null)
        || observation.get("usage_feed") != Some(&Value::Bool(false))
        || observation.contains_key("lane")
    {
        return Err("required scan backend refused, fell back or changed observation mode".into());
    }
    let expected_roles = BTreeSet::from([
        FixtureRole::H1,
        FixtureRole::H2,
        FixtureRole::H3,
        FixtureRole::Copy,
        FixtureRole::DataOnly,
    ]);
    if observed.role_pids.keys().copied().collect::<BTreeSet<_>>() != expected_roles
        || observed
            .role_ranges
            .keys()
            .copied()
            .collect::<BTreeSet<_>>()
            != expected_roles
        || observed.role_pids.values().any(|pid| *pid == 0)
        || observed.role_pids.values().collect::<BTreeSet<_>>().len() != expected_roles.len()
    {
        return Err("incomplete or duplicate independent fixture roles".into());
    }
    let expected_holders =
        [FixtureRole::H1, FixtureRole::H2, FixtureRole::H3].map(|role| observed.role_pids[&role]);
    if observed.holder_pids != expected_holders
        || observed.copy_pid != Some(observed.role_pids[&FixtureRole::Copy])
        || observed.dataonly_pid != Some(observed.role_pids[&FixtureRole::DataOnly])
    {
        return Err("independent role ledger disagrees with owned process population".into());
    }
    let mut executable_ranges = Vec::new();
    for (&role, ranges) in &observed.role_ranges {
        if ranges.is_empty() {
            return Err(format!("{role:?} has no independent live mapping"));
        }
        let mut executable = 0;
        for range in ranges {
            let len = range
                .end
                .checked_sub(range.start)
                .filter(|len| *len > 0)
                .ok_or("empty or reversed independent fixture range")?;
            range
                .file_offset
                .checked_add(len)
                .ok_or("independent fixture extent overflow")?;
            if !matches!(
                range.permissions,
                [b'r' | b'-', b'w' | b'-', b'x' | b'-', b'p' | b's']
            ) {
                return Err("invalid independent fixture permissions".into());
            }
            if range.permissions[2] == b'x' {
                executable += 1;
                let file = if role == FixtureRole::Copy {
                    fixtures.copy_id
                } else {
                    fixtures.provider_id
                };
                executable_ranges.push((role, file, range.file_offset, len, range.permissions));
            }
        }
        if (role == FixtureRole::DataOnly && executable != 0)
            || (role != FixtureRole::DataOnly && executable == 0)
        {
            return Err(format!(
                "{role:?} has the wrong independent executable population"
            ));
        }
    }
    // Sort a Vec, not a set: two equal file-relative mappings stay two inputs.
    executable_ranges.sort_unstable();
    let callers = doc["callers"].as_array().ok_or("missing callers")?;
    let mut caller_pids = BTreeMap::new();
    for caller in callers {
        let id = caller["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or("invalid caller ID")?;
        let pid = caller["pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0)
            .ok_or("invalid caller PID")?;
        if caller_pids.insert(id, pid).is_some() {
            return Err("duplicate public caller ID".into());
        }
    }
    let mut caller_roles = BTreeMap::new();
    for (&role, &pid) in &observed.role_pids {
        let ids: Vec<_> = caller_pids
            .iter()
            .filter(|(_, actual_pid)| **actual_pid == pid)
            .map(|(&id, _)| id)
            .collect();
        // A capped pass reads the named library's programs first and may not
        // reach the copy's; it must then say so for that program.
        let may_be_unread =
            role == FixtureRole::DataOnly || (role == FixtureRole::Copy && named_by_gap(doc, pid));
        if ids.len() > 1 || (!may_be_unread && ids.len() != 1) {
            return Err(format!(
                "{role:?} is missing or ambiguous in public callers"
            ));
        }
        if let Some(id) = ids.first() {
            caller_roles.insert(*id, role);
        }
    }
    let modules = doc["modules"].as_array().ok_or("missing modules")?;
    let path = fixtures.provider.to_str().ok_or("non-UTF8 fixture path")?;
    let mut module_ids = BTreeSet::new();
    let mut original = None;
    for module in modules {
        let id = module["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or("invalid module ID")?;
        if !module_ids.insert(id) {
            return Err("duplicate public module ID".into());
        }
        let paths = module["paths"].as_array().ok_or("missing module paths")?;
        if paths
            .iter()
            .any(|candidate| candidate.as_str() == Some(path))
            && original.replace(id).is_some()
        {
            return Err("ambiguous original-provider module row".into());
        }
    }
    let original = original.ok_or("missing original-provider module row")?;
    let mut edges = BTreeSet::new();
    for edge in doc["edges"].as_array().ok_or("missing edges")? {
        if !edge["entries"]["observation"]
            .as_str()
            .is_some_and(|value| value.starts_with("unknown"))
            || edge["entries"]["coverage"]["state"] != "unknown"
        {
            return Err("scan-only edge invents usage coverage".into());
        }
        if edge["module"].as_str() != Some(original) {
            continue;
        }
        let caller = edge["caller"].as_str().ok_or("missing edge caller")?;
        let role = caller_roles
            .get(caller)
            .ok_or("foreign original-provider edge")?;
        if !matches!(role, FixtureRole::H1 | FixtureRole::H2 | FixtureRole::H3)
            || edge["mapping"]["state"] != "mapped"
            || !edges.insert(*role)
        {
            return Err("wrong, uncertain or duplicate original-provider edge".into());
        }
    }
    if edges != BTreeSet::from([FixtureRole::H1, FixtureRole::H2, FixtureRole::H3]) {
        return Err("incomplete original-provider edge set".into());
    }
    Ok(D4Projection {
        backend,
        provider: fixtures.provider_id,
        edges,
        executable_ranges,
    })
}

fn d4_pair(userspace: &D4Projection, kernel: &D4Projection) -> Result<(), String> {
    if userspace.backend != "userspace"
        || kernel.backend != "kernel"
        || userspace.provider != kernel.provider
        || userspace.edges != kernel.edges
        || userspace.executable_ranges != kernel.executable_ranges
    {
        return Err("backend legs differ in physical provider, exact edges or input ranges".into());
    }
    Ok(())
}

type FixtureFileStamp = (FixtureFileId, u64, i64, i64);

fn d4_fixture_stamps(fixtures: &BuiltFixtures) -> Result<[FixtureFileStamp; 2], String> {
    use std::os::unix::fs::MetadataExt as _;
    let stamp = |file: &std::fs::File| -> Result<FixtureFileStamp, String> {
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        Ok((
            FixtureFileId {
                dev: metadata.dev(),
                ino: metadata.ino(),
            },
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
        ))
    };
    Ok([stamp(&fixtures.provider_file)?, stamp(&fixtures.copy_file)?])
}

// None is population ineligibility, never a positive. Command/mode/shape
// errors remain fatal before selection; an eligible capture uses the complete
// strict oracle unchanged, so its failed assertion cannot become another cap.
fn d4_attempt_projection(
    fixtures: &BuiltFixtures,
    observed: Option<&ObserveOutcome>,
    backend: &str,
) -> Result<Option<D4Projection>, String> {
    let observed = observed.ok_or("command refused or failed")?;
    let doc = &observed.doc;
    let observation = doc["observation"]
        .as_object()
        .ok_or("missing observation")?;
    let identity = observation
        .get("identity")
        .and_then(Value::as_object)
        .ok_or("missing identity result")?;
    if !matches!(backend, "userspace" | "kernel")
        || !doc.is_object()
        || doc["schema"] != "p11scope/inventory/v1"
        || doc["scope"] != "system"
        || identity.get("backend").and_then(Value::as_str) != Some(backend)
        || identity.get("fallback") != Some(&Value::Null)
        || observation.get("usage_feed") != Some(&Value::Bool(false))
        || observation.contains_key("lane")
    {
        return Err("required scan backend refused, fell back or changed observation mode".into());
    }
    let valid_id = |value: &Value| value.as_str().is_some_and(|id| !id.is_empty());
    for caller in doc["callers"].as_array().ok_or("missing callers")? {
        if !caller.is_object()
            || !valid_id(&caller["id"])
            || !caller["pid"]
                .as_u64()
                .is_some_and(|pid| pid > 0 && u32::try_from(pid).is_ok())
        {
            return Err("malformed caller container".into());
        }
    }
    for module in doc["modules"].as_array().ok_or("missing modules")? {
        if !module.is_object()
            || !valid_id(&module["id"])
            || !module["paths"]
                .as_array()
                .is_some_and(|paths| paths.iter().all(Value::is_string))
        {
            return Err("malformed module container".into());
        }
    }
    for edge in doc["edges"].as_array().ok_or("missing edges")? {
        if !edge.is_object()
            || !valid_id(&edge["caller"])
            || !valid_id(&edge["module"])
            || !edge["mapping"].is_object()
            || !edge["mapping"]["state"].is_string()
            || !edge["entries"].is_object()
            || !edge["entries"]["observation"].is_string()
            || !edge["entries"]["coverage"].is_object()
            || !edge["entries"]["coverage"]["state"].is_string()
        {
            return Err("malformed edge container".into());
        }
    }
    let roles = [
        FixtureRole::H1,
        FixtureRole::H2,
        FixtureRole::H3,
        FixtureRole::Copy,
        FixtureRole::DataOnly,
    ];
    if observed.role_pids.len() != roles.len()
        || roles
            .iter()
            .any(|role| !observed.role_pids.contains_key(role))
        || observed.role_pids.values().any(|pid| *pid == 0)
        || observed.role_pids.values().collect::<BTreeSet<_>>().len() != roles.len()
    {
        return Err("incomplete or duplicate independent fixture roles".into());
    }
    let holders =
        [FixtureRole::H1, FixtureRole::H2, FixtureRole::H3].map(|role| observed.role_pids[&role]);
    if observed.holder_pids != holders
        || observed.copy_pid != Some(observed.role_pids[&FixtureRole::Copy])
        || observed.dataonly_pid != Some(observed.role_pids[&FixtureRole::DataOnly])
    {
        return Err("independent role ledger disagrees with owned process population".into());
    }
    if !sweep_selection_qualifies(observed) {
        return Ok(None);
    }
    d4_projection(fixtures, Some(observed), backend).map(Some)
}

fn d4_capture_leg(
    fixtures: &BuiltFixtures,
    backend: &str,
    report_dir: &Path,
) -> Result<D4Projection, String> {
    for cap in [8usize, 32, 128] {
        let mut args = forced_kernel_args(fixtures, cap);
        let index = args
            .iter()
            .position(|arg| arg == "--identity-backend")
            .unwrap();
        args[index + 1] = backend.to_owned();
        let attempt = format!("d4-{backend}-{cap}");
        let observed = attempt_observe(fixtures, &attempt, "sweep", &args, cap, report_dir);
        if let Some(projection) = d4_attempt_projection(fixtures, observed.as_ref(), backend)? {
            copy_negative_without_cap(fixtures, backend, "id-d4.so", report_dir)?;
            return Ok(projection);
        }
    }
    Err("no cap retained one selected supplier and two swept holders".into())
}

/// Functional Btrfs scan baseline only: fresh PIDs and public IDs normalize
/// through independent roles, held file identities and file-relative inputs.
/// Public edges do not enumerate live proof rows; complete-range acceptance is
/// separately covered at the actual kernel adapter/attribution seam. This does
/// not close D4 collision/rollover/overlay, native, remote or performance gates.
#[test]
#[ignore = "development-host Btrfs/privileged lane; gcc-builds fixtures and rejects every refusal"]
fn d4_btrfs_scan_backends_match_exact_fixture_population() {
    let _guard = serial_guard();
    let fixtures = build_fixtures("inventory-identity-d4-paired", 42, "id-d4.so");
    assert!(
        dir_is_btrfs(&fixtures.dir),
        "paired baseline requires actual Btrfs fixtures"
    );
    let report_dir = private_dir();
    let held = d4_fixture_stamps(&fixtures).unwrap();
    let userspace = d4_capture_leg(&fixtures, "userspace", report_dir.path()).unwrap();
    assert_eq!(
        d4_fixture_stamps(&fixtures).unwrap(),
        held,
        "files changed in userspace leg"
    );
    let kernel = d4_capture_leg(&fixtures, "kernel", report_dir.path()).unwrap();
    assert_eq!(
        d4_fixture_stamps(&fixtures).unwrap(),
        held,
        "files changed in kernel leg"
    );
    d4_pair(&userspace, &kernel).unwrap();
}
