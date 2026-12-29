use crate::manifest_getter_failure_records::{
    JudgedCell, check_counts, check_evidence, check_evidence_with_retire, keep_dir,
};
use anyhow::{Context as _, Result, bail, ensure};
use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const STEP: Duration = Duration::from_secs(60);

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn observer_binary() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("P11SCOPE_E2E_OBSERVER") {
        let path = PathBuf::from(path);
        ensure!(
            path.exists(),
            "P11SCOPE_E2E_OBSERVER={} is missing",
            path.display()
        );
        return Ok(path);
    }
    std::env::current_exe()?
        .parent()
        .and_then(Path::parent)
        .map(|dir| dir.join("p11scope"))
        .filter(|path| path.exists())
        .context("no observer binary: set P11SCOPE_E2E_OBSERVER or build p11scope beside this test binary")
}

/// The fixture program, linked fully static (no `-rdynamic`). A host
/// without a C toolchain's static libc (a test-only host) takes a prebuilt
/// copy through `P11SCOPE_GETTER_STATIC_APP`, copied here so the manifest
/// describes the exact file the cell runs. A missing `libc.a` fails the
/// cell by name, never skips it.
fn build_app(dir: &Path) -> Result<PathBuf> {
    let app = dir.join("static_getter_app");
    if let Some(prebuilt) = std::env::var_os("P11SCOPE_GETTER_STATIC_APP") {
        std::fs::copy(&prebuilt, &app).with_context(|| {
            format!(
                "copying P11SCOPE_GETTER_STATIC_APP={}",
                Path::new(&prebuilt).display()
            )
        })?;
    } else {
        let libc = Command::new("cc")
            .arg("-print-file-name=libc.a")
            .output()
            .context("running cc (a C compiler is required to build the static fixture)")?;
        let libc = PathBuf::from(String::from_utf8_lossy(&libc.stdout).trim());
        ensure!(
            libc.is_absolute() && libc.exists(),
            "the static fixture needs libc.a, which cc cannot find (install libc6-dev on \
             Debian/Ubuntu or glibc-static on Fedora, or set P11SCOPE_GETTER_STATIC_APP to a \
             prebuilt `cc -static` build of tests/fixtures/manifest-getter/static_getter_app.c)"
        );
        let status = Command::new("cc")
            .args([
                "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static", "-o",
            ])
            .arg(&app)
            .arg(repo("tests/fixtures/manifest-getter/static_getter_app.c"))
            .status()
            .context("running cc")?;
        ensure!(status.success(), "static fixture build failed");
    }
    exports_no_getter(&app)?;
    Ok(app)
}

/// The fixture linked dynamically (`PT_INTERP`), still exporting no
/// PKCS#11 symbol: a program that embeds its provider.
fn build_dynamic_app(dir: &Path) -> Result<PathBuf> {
    let app = dir.join("dynamic_getter_app");
    let status = Command::new("cc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&app)
        .arg(repo("tests/fixtures/manifest-getter/static_getter_app.c"))
        .status()
        .context("running cc (a C compiler is required to build the fixture)")?;
    ensure!(status.success(), "dynamic fixture build failed");
    let headers = Command::new("readelf").arg("-l").arg(&app).output()?;
    ensure!(
        String::from_utf8_lossy(&headers.stdout).contains("INTERP"),
        "the dynamic fixture has no PT_INTERP"
    );
    exports_no_getter(&app)?;
    Ok(app)
}

/// The shape under test: no PKCS#11 getter in the dynamic symbol table.
fn exports_no_getter(app: &Path) -> Result<()> {
    let output = Command::new("readelf")
        .arg("--dyn-syms")
        .arg(app)
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    ensure!(
        !text.contains("C_Get"),
        "the fixture exports a PKCS#11 getter: {text}"
    );
    Ok(())
}

/// A real cgroup v2 leaf holding only the app, removed when dropped
/// (after the app has exited).
struct ScratchCgroup(PathBuf);

impl ScratchCgroup {
    fn holding(pid: u32) -> Result<Self> {
        let path = PathBuf::from(format!(
            "/sys/fs/cgroup/p11scope-getter-cell-{}",
            std::process::id()
        ));
        std::fs::create_dir(&path)
            .with_context(|| format!("creating the cell cgroup {}", path.display()))?;
        let cgroup = Self(path);
        std::fs::write(cgroup.0.join("cgroup.procs"), format!("{pid}\n"))
            .context("moving the app into the cell cgroup")?;
        Ok(cgroup)
    }
}

impl Drop for ScratchCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CellScope {
    /// `profile --pid` of a static program.
    StaticPid,
    /// `profile --cgroup` of a dynamically linked program.
    DynamicCgroup,
}

/// The script's manifest of a program with getters only. `getters` empty
/// keeps every one it names, else only those.
fn getter_manifest(app: &Path, out: &Path, getters: &[&str]) -> Result<()> {
    let output = Command::new("python3")
        .args(["-I", "-S"])
        .arg(repo("scripts/p11scope-manifest.py"))
        .arg(app)
        .arg("-o")
        .arg(out)
        .output()
        .context("running p11scope-manifest.py")?;
    ensure!(
        output.status.success(),
        "p11scope-manifest.py failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    if !getters.is_empty() {
        let mut document: serde_json::Value = serde_json::from_slice(&std::fs::read(out)?)?;
        let named = document["getters"]
            .as_array_mut()
            .context("the manifest names no getters")?;
        named.retain(|getter| getters.iter().any(|name| getter["name"] == *name));
        ensure!(named.len() == getters.len(), "a getter is missing");
        std::fs::write(out, serde_json::to_vec(&document)?)?;
    }
    Ok(())
}

struct App {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

impl App {
    fn spawn(app: &Path, rounds: u32, mode: &str) -> Result<Self> {
        Self::spawn_with(app, &[rounds.to_string().as_str(), mode])
    }

    fn spawn_with(app: &Path, args: &[&str]) -> Result<Self> {
        let mut child = Command::new(app)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .context("spawning the static app")?;
        let stdin = child.stdin.take().context("app stdin")?;
        let stdout = child.stdout.take().context("app stdout")?;
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            stdin,
            lines,
        })
    }

    fn expect(&mut self, prefix: &str) -> Result<String> {
        let line = self
            .lines
            .recv_timeout(STEP)
            .with_context(|| format!("the app never printed {prefix:?}"))?;
        ensure!(
            line.starts_with(prefix),
            "expected {prefix:?}, got {line:?}"
        );
        Ok(line)
    }

    fn gate(&mut self, byte: u8) -> Result<()> {
        self.stdin.write_all(&[byte])?;
        self.stdin.flush()?;
        Ok(())
    }
}

impl Drop for App {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

fn wait_for_text(path: &Path, needle: &str, observer: &mut Child) -> Result<()> {
    let deadline = Instant::now() + STEP;
    loop {
        if std::fs::read_to_string(path).is_ok_and(|text| text.contains(needle)) {
            return Ok(());
        }
        if let Some(status) = observer.try_wait()? {
            bail!(
                "the observer exited {status} before {needle:?}: {}",
                tail(path)
            );
        }
        ensure!(
            Instant::now() < deadline,
            "no {needle:?} from the observer: {}",
            tail(path)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn tail(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<_> = text.lines().rev().take(40).collect();
    lines.into_iter().rev().collect::<Vec<_>>().join("\n")
}

/// Needle for one hook-attach receipt line: the engine prints
/// `file_offset={offset:#x} abi={abi:?}`, so the needle carries the
/// product's trailing delimiter — without it a hex-prefix offset
/// (e.g. `0x2ce`) also matches another offset's line (`0x2ce0`).
fn attach_receipt_needle(offset: u64) -> String {
    format!("dynamic export attached file_offset={offset:#x} ")
}

/// Waits until every address reads back as an int3 through the target's
/// own memory: the kernel installed the uprobe there.
fn wait_for_breakpoints(
    pid: u32,
    addresses: &[u64],
    observer: &mut Child,
    log: &Path,
) -> Result<()> {
    let deadline = Instant::now() + STEP;
    let mut mem = std::fs::File::open(format!("/proc/{pid}/mem"))?;
    loop {
        let mut armed = 0;
        for address in addresses {
            let mut byte = [0u8];
            mem.seek(SeekFrom::Start(*address))?;
            mem.read_exact(&mut byte)?;
            armed += usize::from(byte[0] == 0xcc);
        }
        if armed == addresses.len() {
            return Ok(());
        }
        if let Some(status) = observer.try_wait()? {
            bail!(
                "the observer exited {status} before the table probes armed: {}",
                tail(log)
            );
        }
        ensure!(
            Instant::now() < deadline,
            "only {armed}/{} table functions were probed: {}",
            addresses.len(),
            tail(log)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Keeps the program alive briefly after its calls: the observer drains
/// a getter's return record on its next tick, and one drained after the
/// process exited cannot be attributed to it (a named interface-selection
/// loss for a program that exits right after its getter). The cells
/// test the getter path, not that exit race.
fn settle() {
    std::thread::sleep(Duration::from_secs(2));
}

/// The manifest's getter file offsets.
fn manifest_getter_offsets(manifest: &Path) -> Result<Vec<u64>> {
    let written: serde_json::Value = serde_json::from_slice(&std::fs::read(manifest)?)?;
    written["getters"]
        .as_array()
        .context("manifest getters")?
        .iter()
        .map(|getter| {
            getter["resolution"]["file_offset"]
                .as_u64()
                .context("getter file offset")
        })
        .collect()
}

/// The observer's small-cookie probes at each getter offset in `object`,
/// counted per side (`true` = return), from its link fdinfo (which names
/// each link's path and its probes' cookies and offsets); `None` when the
/// kernel's fdinfo lists no probe offsets. A cookie is
/// `slot | descriptor << 32`, so a getter hook (a capture-local cookie)
/// and a count-only static slot at the same offset (descriptor 0) both
/// carry a small cookie; only the count tells them apart.
fn getter_hook_probes(
    observer: &Child,
    object: &Path,
    offsets: &[u64],
) -> Result<Option<BTreeMap<(bool, u64), usize>>> {
    let path_line = format!("path:\t{}", object.display());
    let mut listed = false;
    let mut probes = BTreeMap::new();
    for entry in std::fs::read_dir(format!("/proc/{}/fdinfo", observer.id()))? {
        let Ok(text) = std::fs::read_to_string(entry?.path()) else {
            continue;
        };
        let kind = if text.contains("link_type:\turetprobe_multi") {
            true
        } else if text.contains("link_type:\tuprobe_multi") {
            false
        } else {
            continue;
        };
        listed |= text.contains("uprobe_cnt:");
        if !text.lines().any(|line| line == path_line) {
            continue;
        }
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let (Some(cookie), Some(offset)) = (fields.next(), fields.next()) else {
                continue;
            };
            let (Ok(cookie), Some(Ok(offset))) = (
                cookie.parse::<u64>(),
                offset
                    .strip_prefix("0x")
                    .map(|hex| u64::from_str_radix(hex, 16)),
            ) else {
                continue;
            };
            if cookie < 1 << 32 && offsets.contains(&offset) {
                *probes.entry((kind, offset)).or_insert(0) += 1;
            }
        }
    }
    Ok(listed.then_some(probes))
}

/// The observer's uprobe-multi links, entry and return. Every kernel with
/// multi links names the link type in fdinfo, also one (6.6) whose fdinfo
/// lists no probe offsets.
fn multi_link_count(observer: &Child) -> Result<usize> {
    let mut links = 0;
    for entry in std::fs::read_dir(format!("/proc/{}/fdinfo", observer.id()))? {
        let Ok(text) = std::fs::read_to_string(entry?.path()) else {
            continue;
        };
        if text.contains("link_type:\tuprobe_multi") || text.contains("link_type:\turetprobe_multi") {
            links += 1;
        }
    }
    Ok(links)
}

/// Waits until the observer holds the getter hooks themselves: one more
/// entry and one more return small-cookie probe at every getter offset
/// than `baseline` held. A count-only static slot at a getter offset (a
/// getter-only manifest's startup slot) also carries a small cookie, so a
/// cell whose static slots exist before its getter hooks passes the
/// count it took before the hooks could attach. A breakpoint byte alone
/// does not prove the return is watched.
///
/// A kernel whose fdinfo lists no probe offsets cannot show which offsets
/// are watched. There `links_before`, the [`multi_link_count`] taken before
/// the dlopen, makes the wait end at one new entry and one new return link
/// per getter. Without it, or with no multi link to start from (a kernel
/// that attaches probe by probe), the breakpoint wait is the only sync.
fn wait_for_getter_hooks_since(
    observer: &mut Child,
    object: &Path,
    offsets: &[u64],
    baseline: &BTreeMap<(bool, u64), usize>,
    links_before: Option<usize>,
    log: &Path,
) -> Result<()> {
    let deadline = Instant::now() + STEP;
    loop {
        let missing = match getter_hook_probes(observer, object, offsets)? {
            Some(probes) => offsets
                .iter()
                .flat_map(|offset| [(false, *offset), (true, *offset)])
                .filter(|key| {
                    probes.get(key).copied().unwrap_or(0) <= baseline.get(key).copied().unwrap_or(0)
                })
                .collect::<Vec<_>>(),
            None => {
                let Some(before) = links_before.filter(|links| *links > 0) else {
                    return Ok(());
                };
                if multi_link_count(observer)? >= before + 2 * offsets.len() {
                    return Ok(());
                }
                // Which offsets the links watch is unknown here: name all.
                offsets
                    .iter()
                    .flat_map(|offset| [(false, *offset), (true, *offset)])
                    .collect()
            }
        };
        if missing.is_empty() {
            return Ok(());
        }
        if let Some(status) = observer.try_wait()? {
            bail!(
                "the observer exited {status} before the getter hooks attached: {}",
                tail(log)
            );
        }
        ensure!(
            Instant::now() < deadline,
            "getter hook probes missing at {missing:x?} (baseline {baseline:x?}): {}",
            tail(log)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_getter_hooks(
    observer: &mut Child,
    object: &Path,
    offsets: &[u64],
    log: &Path,
) -> Result<()> {
    wait_for_getter_hooks_since(observer, object, offsets, &BTreeMap::new(), None, log)
}

pub(crate) fn parse_fields(line: &str) -> BTreeMap<String, String> {
    line.split_whitespace()
        .filter_map(|field| field.split_once('='))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

/// One getter-only cell: `getters` in the manifest, `mode` in the app.
/// `gated` waits until every published table function is probed before
/// releasing the calls, so the counts must be exact; otherwise the calls
/// race the table attach and the cell checks that the window is named.
fn run_cell(tag: &str, getters: &[&str], mode: &str, gated: bool, scope: CellScope) -> Result<()> {
    run_cell_with(tag, getters, mode, gated, scope, false, &[], &[])
}

/// `prefetch`: the program calls its getters and fetches its tables
/// before the capture starts, so no getter returns while it runs; the
/// memory scan of the manifest's program object must find the tables
/// and count every table call exactly, with no unreturned-getter cause.
/// `extra_causes`/`extra_skips` name what the cell's shape honestly
/// adds to the attach window.
#[allow(clippy::too_many_arguments)]
fn run_cell_with(
    tag: &str,
    getters: &[&str],
    mode: &str,
    gated: bool,
    scope: CellScope,
    prefetch: bool,
    extra_causes: &[&str],
    extra_skips: &[&str],
) -> Result<()> {
    let observer = observer_binary()?;
    let dir = tempfile::tempdir()?;
    let app_path = match scope {
        CellScope::StaticPid => build_app(dir.path())?,
        CellScope::DynamicCgroup => build_dynamic_app(dir.path())?,
    };
    let manifest = dir.path().join("getters.json");
    getter_manifest(&app_path, &manifest, getters)?;
    let getter_offsets = manifest_getter_offsets(&manifest)?;
    let hooked: Vec<&str> = if getters.is_empty() {
        vec!["C_GetFunctionList", "C_GetInterface", "C_GetInterfaceList"]
    } else {
        getters.to_vec()
    };
    let written: serde_json::Value = serde_json::from_slice(&std::fs::read(&manifest)?)?;
    let mut named: Vec<&str> = written["getters"]
        .as_array()
        .context("manifest getters")?
        .iter()
        .filter_map(|getter| getter["name"].as_str())
        .collect();
    named.sort_unstable();
    let mut want = hooked.clone();
    want.sort_unstable();
    ensure!(
        named == want,
        "the manifest names {named:?}, expected {want:?}"
    );
    let rounds = 25;
    // Declared before the app so it is removed after the app exited.
    let mut cgroup = None;
    let mut app = App::spawn(&app_path, rounds, mode)?;
    let ready = parse_fields(&app.expect("READY ")?);
    let pid: u32 = ready.get("pid").context("ready pid")?.parse()?;
    let getter_addresses: Vec<u64> = hooked
        .iter()
        .map(|name| {
            let value = ready
                .get(&format!("getter_{name}"))
                .with_context(|| format!("ready getter {name}"))?;
            Ok(u64::from_str_radix(value.trim_start_matches("0x"), 16)?)
        })
        .collect::<Result<_>>()?;
    let prefetched = if prefetch {
        app.gate(b'G')?;
        Some(parse_fields(&app.expect("PUBLISHED ")?))
    } else {
        None
    };
    let target: Vec<String> = match scope {
        CellScope::StaticPid => vec!["--pid".into(), pid.to_string()],
        CellScope::DynamicCgroup => {
            let held = ScratchCgroup::holding(pid)?;
            let path = held.0.display().to_string();
            cgroup = Some(held);
            vec!["--cgroup".into(), path]
        }
    };
    let report = dir.path().join("profile.json");
    let log = dir.path().join("observer.log");
    let keep = keep_dir(tag);
    let log_file = std::fs::File::create(&log)?;
    let mut command = Command::new(&observer);
    command
        .arg("profile")
        .args(&target)
        .arg("--manifest")
        .arg(&manifest)
        .args(["--duration", "120s", "-o"])
        .arg(&report)
        .stdin(Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file)
        .die_with_parent();
    // The hook-attach receipts print only under the explicit opt-in
    // switch (never under `-v`): every getter cell sets it, the cgroup
    // cell gates on the per-offset lines.
    command.env("P11SCOPE_CAPTURE_DIAGNOSTICS", "1");
    let mut child = command.spawn().context("spawning the observer")?;
    let result = (|| -> Result<(serde_json::Value, String)> {
        wait_for_text(&log, "p11scope: capturing:", &mut child)?;
        // Every hooked getter is probed before the program calls one: a
        // cgroup capture attaches them only after its loader armed.
        wait_for_breakpoints(pid, &getter_addresses, &mut child, &log)?;
        if scope == CellScope::DynamicCgroup {
            // The fdinfo small-cookie count cannot tell a count-only
            // static slot from the getter hook at the same offset, and
            // the hooks attach past `capturing`: wait for the engine's
            // per-offset attach receipts, so the calls below cannot run
            // ahead of the hooks that must observe them.
            for offset in &getter_offsets {
                wait_for_text(&log, &attach_receipt_needle(*offset), &mut child)?;
            }
        }
        wait_for_getter_hooks(&mut child, &app_path, &getter_offsets, &log)?;
        let published = match &prefetched {
            Some(published) => published.clone(),
            None => {
                app.gate(b'G')?;
                if !gated {
                    // Both gates at once: the table calls follow the
                    // getter's return immediately, inside the attach
                    // window.
                    app.gate(b'C')?;
                }
                parse_fields(&app.expect("PUBLISHED ")?)
            }
        };
        let addresses: Vec<u64> = published
            .iter()
            .filter(|(key, _)| key.starts_with("C_"))
            .map(|(_, value)| u64::from_str_radix(value.trim_start_matches("0x"), 16))
            .collect::<Result<_, _>>()?;
        ensure!(!addresses.is_empty(), "no published table addresses");
        if gated {
            wait_for_breakpoints(pid, &addresses, &mut child, &log)?;
            app.gate(b'C')?;
        }
        let done = app.expect("DONE ")?;
        println!("GETTER_CELL {tag} ledger {done}");
        settle();
        if !gated {
            // Keep the program alive until the late table attach landed,
            // so the report covers the window rather than an exit race.
            wait_for_breakpoints(pid, &addresses, &mut child, &log)?;
        }
        app.gate(b'X')?;
        let deadline = Instant::now() + STEP * 3;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            ensure!(
                Instant::now() < deadline,
                "the observer never stopped: {}",
                tail(&log)
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        println!("GETTER_CELL {tag} observer {status}");
        ensure!(status.success(), "profile exited {status}: {}", tail(&log));
        let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&report)?)?;
        let judged = JudgedCell {
            tag,
            report: &report,
            done: &done,
            manifest: &manifest,
            log: &log,
            keep_dir: &keep,
        };
        check_counts(&judged, |name| {
            // The getters are probed from the start; only table calls can
            // fall inside the attach window. A prefetching program called
            // its getters before the capture: none of those is counted.
            let getter = hooked.contains(&name);
            (gated || getter, prefetch && getter)
        })?;
        Ok((report, done))
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        println!("GETTER_CELL {tag} observer log:\n{}", tail(&log));
    }
    let (report, done) = result?;
    drop(app);
    drop(cgroup);
    let judged = JudgedCell {
        tag,
        report: &report,
        done: &done,
        manifest: &manifest,
        log: &log,
        keep_dir: &keep,
    };
    // Only the cgroup cell rebuilds mid-capture (its program exits
    // while observed), so only it can take the characterized vacuous
    // retire window; every other cell keeps the pinned oracle.
    if scope == CellScope::DynamicCgroup {
        check_evidence_with_retire(&judged, extra_causes, extra_skips)
    } else {
        check_evidence(&judged, extra_causes, extra_skips)
    }
}

#[test]
#[ignore = "privileged: profile --pid with a getter-only manifest (both getters) counts a static program's table calls exactly"]
fn privileged_getter_only_manifest_both_getters_counts_static_program_exactly() -> Result<()> {
    run_cell(
        "both",
        &["C_GetFunctionList", "C_GetInterface"],
        "both",
        true,
        CellScope::StaticPid,
    )
}

#[test]
#[ignore = "privileged: profile --pid with a C_GetFunctionList-only manifest counts a static program's table calls exactly"]
fn privileged_getter_only_manifest_function_list_counts_static_program_exactly() -> Result<()> {
    run_cell(
        "list",
        &["C_GetFunctionList"],
        "list",
        true,
        CellScope::StaticPid,
    )
}

#[test]
#[ignore = "privileged: getter-only manifest table calls made right after the getter returns are never hidden: the attach window is named"]
fn privileged_getter_only_manifest_calls_inside_the_attach_window_are_disclosed() -> Result<()> {
    run_cell(
        "window",
        &["C_GetFunctionList", "C_GetInterface"],
        "both",
        false,
        CellScope::StaticPid,
    )
}

#[test]
#[ignore = "privileged: the helper's default manifest (all three getters) counts a static program's table calls exactly"]
fn privileged_default_getter_manifest_counts_static_program_exactly() -> Result<()> {
    run_cell("default", &[], "both", true, CellScope::StaticPid)
}

#[test]
#[ignore = "privileged: profile --cgroup arms a dynamically linked embedding program's loader for its getters and counts its table calls exactly"]
fn privileged_getter_manifest_counts_a_dynamic_program_under_cgroup_exactly() -> Result<()> {
    // At the program's exit its scanned table's probes retire, while the
    // getter probes stay for later processes of the scope; they share one
    // attach group, so they are reattached and the report names that
    // short reattach window (a real interval, though nothing ran in it).
    // The program's proven exit leaves the table's cover with zero
    // mappers, so its retire loses nothing and files no R1 row
    // (v0.7.2 retire-window lane, audit H1b: the v0.7.1 expectation).
    // When the retire files before the exit settles it instead opens
    // exactly one vacuous counting-coverage window over the two
    // dynamic slots, which `check_evidence_with_retire` accepts by
    // name with counts exact.
    run_cell_with(
        "cgroup",
        &["C_GetFunctionList", "C_GetInterface"],
        "both",
        true,
        CellScope::DynamicCgroup,
        false,
        &["skipped", "multi_rebuild_gaps"],
        &[
            "discovery unavailable",
            "static probes detached and exact pairs reattached",
        ],
    )
}

#[test]
#[ignore = "privileged: a static program that fetched its tables before the capture is counted exactly through the scanned program object"]
fn privileged_getter_manifest_counts_a_program_that_fetched_before_the_capture() -> Result<()> {
    // The program selected its interface before the capture, so which
    // interface it chose stays unknown: named, never hidden.
    run_cell_with(
        "prefetch",
        &[],
        "both",
        true,
        CellScope::StaticPid,
        true,
        &["interface_selection"],
        &[],
    )
}

/// The embedding provider as a shared object a `run` child loads after
/// the capture started: `static_getter_app.c` built `-shared` with only
/// `getter_app_main` exported, and `dlopen_loader.c` to load and run it.
fn build_dlopen_fixture(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let library = dir.join("libembedded_getter.so");
    let status = Command::new("cc")
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            "-shared",
            "-Dmain=getter_app_main",
        ])
        .arg(format!(
            "-Wl,--version-script={}",
            repo("tests/fixtures/manifest-getter/embedded.map").display()
        ))
        .arg("-o")
        .arg(&library)
        .arg(repo("tests/fixtures/manifest-getter/static_getter_app.c"))
        .status()
        .context("running cc (a C compiler is required to build the fixture)")?;
    ensure!(status.success(), "embedded library build failed");
    exports_no_getter(&library)?;
    let loader = dir.join("dlopen_loader");
    let status = Command::new("cc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&loader)
        .arg(repo("tests/fixtures/manifest-getter/dlopen_loader.c"))
        .arg("-ldl")
        .status()
        .context("running cc")?;
    ensure!(status.success(), "loader build failed");
    Ok((library, loader))
}

/// The staging dir for the dlopen fixture a `run` child loads: the
/// runner points `CARGO_TARGET_TMPDIR` at an owned-child-writable dir
/// (like the other owned-run cells), never under the root-owned 0700
/// TMPDIR the dropped child cannot traverse. `None` when the runner did
/// not provide it: there is no TMPDIR fallback.
fn run_child_staging_dir_from(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    lookup("CARGO_TARGET_TMPDIR").map(PathBuf::from)
}

fn run_child_staging_dir() -> Result<PathBuf> {
    run_child_staging_dir_from(|name| std::env::var_os(name)).context(
        "the run-child dlopen cell needs CARGO_TARGET_TMPDIR, the runner-provided \
         owned-child-writable dir: its fixture must live where the sudo-dropped \
         run child can read it, never under the root-owned 0700 TMPDIR",
    )
}

/// Copies the dlopen fixture into the owned-child-writable staging dir
/// and chmods both files 0755, so the sudo-dropped `run` child can exec
/// the loader and dlopen the library whatever the ambient umask. Returns
/// the staged (library, loader) paths; the manifest must be generated
/// from the staged library, since it embeds the object path.
fn stage_run_child_fixture(
    staging: &Path,
    library: &Path,
    loader: &Path,
) -> Result<(PathBuf, PathBuf)> {
    use std::os::unix::fs::PermissionsExt as _;
    let staged_library = staging.join("libembedded_getter.so");
    let staged_loader = staging.join("dlopen_loader");
    for (source, staged) in [(library, &staged_library), (loader, &staged_loader)] {
        std::fs::copy(source, staged)
            .with_context(|| format!("staging {} for the run child", source.display()))?;
        std::fs::set_permissions(staged, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok((staged_library, staged_loader))
}

/// The observer's stdout, which carries the `run` child's protocol lines
/// (the child inherits it); other lines are skipped.
struct RunLines(mpsc::Receiver<String>);

impl RunLines {
    fn expect(&self, prefix: &str) -> Result<String> {
        let deadline = Instant::now() + STEP;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self
                .0
                .recv_timeout(left)
                .with_context(|| format!("the run child never printed {prefix:?}"))?;
            if line.starts_with(prefix) {
                return Ok(line);
            }
        }
    }
}
