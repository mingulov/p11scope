
fn key_ops_through_churn_inner(
    workload: &E2eWorkload,
    module: &str,
    observer: &Path,
) -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let tag = "KEYOPS_CHURN";
    let out = workload.path("inv.json");
    let event_log = workload.path("events.jsonl");
    let gate = workload.path("gate");
    let workload_out = workload.path("mt_sign.out");
    let observer_out = workload.path("observer.out");
    let mut target = workload.spawn_mt_sign(&workload_out, module, &gate, 1, 3)?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    let pid = target.child.id();
    println!("{tag} workload spawned pid={pid}");
    let mut churn_evidence = churn_cell::ChurnFailureEvidence::arm(
        &out,
        &observer_out,
        &event_log,
        &workload_out,
        &workload.path("churn"),
    );
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let churn = churn_cell::spawn_provider_churn(workload, module, std::sync::Arc::clone(&stop));
    let observer_log = std::fs::File::create(&observer_out)?;
    let mut child = Command::new(observer)
        .args([
            "inventory",
            "--system",
            "--key-operations",
            "--key-sizes",
            "--event-log",
            event_log.to_str().context("event log path")?,
            "--duration",
            "90",
            "--json",
            "-o",
            out.to_str().context("out path")?,
        ])
        .stdin(Stdio::null())
        .stdout(observer_log.try_clone()?)
        .stderr(observer_log)
        .die_with_parent()
        .spawn()
        .context("spawning the observer")?;
    println!("{tag} observer spawned pid={}", child.id());
    let outcome = (|| -> Result<u64> {
        let seat_deadline = Instant::now() + Duration::from_secs(80);
        loop {
            let text = std::fs::read_to_string(&observer_out).unwrap_or_default();
            if text.lines().any(|line| {
                line == "p11scope: semantic lane ready; mechanisms and API results are recorded \
                         from now on (key operations: recorded)"
            }) {
                break;
            }
            if let Some(status) = child.try_wait()? {
                anyhow::bail!(
                    "the observer exited before key tracking started: {}",
                    observer_evidence(&observer_out, &out, &format!("exited {status}"))
                );
            }
            target.ensure_alive("before key tracking started")?;
            ensure!(
                !churn.is_finished(),
                "the churn generator stopped early: {:?}",
                stop.load(Ordering::SeqCst)
            );
            ensure!(
                Instant::now() < seat_deadline,
                "key tracking never started through provider churn: {}",
                observer_evidence(&observer_out, &out, "still running")
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let text = std::fs::read_to_string(&observer_out).unwrap_or_default();
        let (waiting, changes) = churn_cell::churn_waiting_changes(&text);
        ensure!(
            waiting > 0 && changes > 0,
            "the churn never reached the settle gate (waiting lines {waiting}, provider changes \
             {changes}); the cell would not prove the per-provider seat"
        );
        ensure!(
            !text.contains("pinned provider object changed"),
            "a deleted unadmitted churn copy refused the start: {}",
            observer_evidence(&observer_out, &out, "seated")
        );
        println!("{tag} seated through churn: waiting lines {waiting}, provider changes {changes}");
        let transcript = std::fs::read_to_string(&workload_out)?;
        mt_key_wait_matched(&event_log, &transcript, pid)?;
        let observed = churn_cell::key_ops_churn_wait_modules(
            &event_log,
            &mut child,
            &observer_out,
            &out,
            churn_cell::CHURN_OBSERVED_MODULES,
            Duration::from_secs(60),
        )?;
        let mut names: Vec<&str> = observed
            .iter()
            .filter_map(|path| path.rsplit('/').next())
            .collect();
        names.sort();
        println!(
            "{tag} observer saw {} churn copies: {}",
            observed.len(),
            names.join(",")
        );
        std::fs::write(&gate, b"open\n")?;
        target.wait_for("LEDGER ", Duration::from_secs(120))?;
        let transcript = std::fs::read_to_string(&workload_out)?;
        mt_sign_ledger_signs(&transcript)
    })();
    stop.store(true, Ordering::SeqCst);
    let (spawned, deleted) = churn
        .join()
        .map_err(|_| anyhow::anyhow!("churn thread panicked"))??;
    let ledger_signs = outcome?;
    println!("{tag} churn loaders spawned={spawned} deleted_while_running={deleted}");
    ensure!(
        deleted >= 3,
        "only {deleted} churn copies were deleted while churn ran; the cell would not prove \
         that deleting an unadmitted provider leaves the start alone"
    );
    target.ensure_alive("after LEDGER before the observer stopped")?;
    let stop_deadline = Instant::now() + Duration::from_secs(150);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        ensure!(
            Instant::now() < stop_deadline,
            "the observer did not stop: {}",
            observer_evidence(&observer_out, &out, "still running")
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    ensure!(
        status.success(),
        "the observer exited with {status}: {}",
        observer_evidence(&observer_out, &out, &format!("exited {status}"))
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out)?).context("observer report json")?;
    let churn_modules = report
        .get("modules")
        .and_then(serde_json::Value::as_array)
        .context("modules")?
        .iter()
        .filter(|module| {
            module
                .get("paths")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|paths| {
                    paths.iter().any(|path| {
                        path.as_str()
                            .is_some_and(|path| path.contains("/churn/churn-"))
                    })
                })
        })
        .count();
    ensure!(
        churn_modules >= 3,
        "the report lists {churn_modules} churn copies (spawned {spawned}); the churn did not \
         reach the observer"
    );
    let pending = report
        .get("gaps")
        .and_then(serde_json::Value::as_array)
        .context("gaps array")?
        .iter()
        .filter(|gap| {
            gap.get("subject").and_then(serde_json::Value::as_str)
                == Some(crate::inventory::SCAN_SEAL_PENDING_SUBJECT)
                && gap
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|reason| reason.contains("/churn/churn-"))
        })
        .count();
    ensure!(
        pending >= 2,
        "only {pending} churn copies are named under key tracking pending; copies that came \
         and went after the seat must each be named: {}",
        observer_evidence(&observer_out, &out, &format!("exited {status}"))
    );
    println!("{tag} pending churn copies named={pending}");
    let observations = report
        .get("object_observations")
        .context("object_observations")?;
    let verdict = judge_key_sizes_observations(observations, ledger_signs)
        .with_context(|| observer_evidence(&observer_out, &out, &format!("exited {status}")))?;
    println!("{tag} {verdict} ledger={ledger_signs} churn_modules={churn_modules}");
    churn_cell::export_churn_success_files(&out, &event_log);
    churn_evidence.disarm();
    Ok(())
}

// ---------------------------------------------------------------------------
// Key-sizes Task 4 privacy canary: sentinel payload guards beside the live
// C_Sign length cell (S-protocol) and the live C_Verify buffers
// (V-protocol) prove no payload byte reaches the JSON report, the event
// log, the observer log (verbose text included) or any dumpable BPF map
// owned by the observer. Non-vacuity controls: every scanner must find
// an injected marker copy (positive controls), and the RSA-2048 size
// verdict must publish (the length path ran).
// ---------------------------------------------------------------------------

/// Must match `CANARY_MARK` in `tests/fixtures/public-cli/keysize_canary.c`
/// exactly; the positive-control test below pins the spelling from this
/// side, and the live cell pins it against the workload's SENTINEL line.
const KEYSIZE_CANARY_MARKER: &[u8] = b"K3YS1Z3CANARY!";

/// PKCS#11 functions the canary workload calls: setup, 3x sign+verify,
/// teardown. The cell manifest resolves exactly these.
const KEYSIZE_CANARY_FUNCTIONS: &[&str] = &[
    "C_Initialize",
    "C_GetSlotList",
    "C_OpenSession",
    "C_Login",
    "C_GenerateKeyPair",
    "C_SignInit",
    "C_Sign",
    "C_VerifyInit",
    "C_Verify",
    "C_DestroyObject",
    "C_Logout",
    "C_CloseSession",
    "C_Finalize",
];

fn keysize_canary_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/public-cli/keysize_canary.c")
}

/// The canary scanner: true when the marker appears anywhere in the
/// surface. Byte search, no decoding, so an encoded leak still matches
/// only when the raw marker bytes are present.
fn keysize_canary_scan(haystack: &[u8]) -> bool {
    haystack
        .windows(KEYSIZE_CANARY_MARKER.len())
        .any(|window| window == KEYSIZE_CANARY_MARKER)
}

/// The map-dump text scanner: the raw scan (BTF-decoded strings read
/// as ASCII) plus the hex scan (plain hex bytes of any width). It runs
/// over the `-j` document text beside the cell decoder below, covering
/// the BTF `formatted` section; it cannot read `-j` byte cells or
/// decimal renderings (pinned below), which is why the decoder exists.
fn keysize_canary_scan_map_dump(haystack: &[u8]) -> bool {
    if keysize_canary_scan(haystack) {
        return true;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut needle = Vec::with_capacity(KEYSIZE_CANARY_MARKER.len() * 2);
    for byte in KEYSIZE_CANARY_MARKER {
        needle.push(HEX[(byte >> 4) as usize]);
        needle.push(HEX[(byte & 0x0f) as usize]);
    }
    let flat: Vec<u8> = haystack
        .iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| byte.to_ascii_lowercase())
        .collect();
    flat.windows(needle.len()).any(|window| window == needle)
}

/// One `bpftool -j map dump` byte cell: a `"0xHH"` hex string or a
/// 0-255 int (mirrors `_raw_bytes` in
/// `scripts/dump-owned-bpf-maps.py`; bpftool versions differ).
/// Anything else fails the caller: an undecodable cell is unscanned
/// surface, not a pass.
fn keysize_canary_json_dump_cell(cell: &serde_json::Value) -> Result<u8> {
    if let Some(byte) = cell.as_u64() {
        let byte = u8::try_from(byte)
            .map_err(|_| anyhow::anyhow!("KEYCANARY: map dump cell {byte} is not a byte"))?;
        return Ok(byte);
    }
    let text = cell
        .as_str()
        .with_context(|| format!("KEYCANARY: map dump cell is not a byte: {cell}"))?;
    let hex = text
        .strip_prefix("0x")
        .with_context(|| format!("KEYCANARY: map dump cell is not 0x-hex: {text}"))?;
    ensure!(
        hex.len() == 2,
        "KEYCANARY: map dump cell is not one byte: {text}"
    );
    u8::from_str_radix(hex, 16)
        .with_context(|| format!("KEYCANARY: map dump cell is not hex: {text}"))
}

/// A `key`/`value` byte array of one `-j` entry, decoded to raw bytes.
fn keysize_canary_json_dump_array(cells: &serde_json::Value) -> Result<Vec<u8>> {
    let cells = cells
        .as_array()
        .context("KEYCANARY: map dump key/value is not an array")?;
    cells.iter().map(keysize_canary_json_dump_cell).collect()
}

/// One decoded `key`/`value` byte array of one `-j` entry: exactly
/// `expected` bytes (the map's `bytes_key`/`bytes_value` from `bpftool
/// map list -j`), or the dump fails the caller. Mirrors `_raw_bytes`
/// in `scripts/dump-owned-bpf-maps.py`, which rejects any other
/// length: a short or long cell row is a dump the cell cannot trust,
/// not a pass.
fn keysize_canary_json_dump_sized_array(
    cells: &serde_json::Value,
    expected: usize,
    what: &str,
) -> Result<Vec<u8>> {
    let bytes = keysize_canary_json_dump_array(cells)?;
    ensure!(
        bytes.len() == expected,
        "KEYCANARY: map dump {what} is not {expected} bytes: got {}",
        bytes.len()
    );
    Ok(bytes)
}

/// Raw bytes of every key/value cell in one `bpftool -j map dump`
/// document, in document order, plus the refused-cell count: entries
/// carry `key` plus `value` (or per-CPU `values`), with optional BTF
/// `formatted` the text scan already covers. Every decoded key must be
/// exactly `key_len` bytes and every readable value exactly `value_len`
/// bytes (the map's `bytes_key`/`bytes_value` from `bpftool map list
/// -j`); a short or long row fails the caller. A `value` may also be
/// the exact refusal blob `{"error": "<glibc strerror>"}` bpftool
/// emits when the kernel refuses a cell lookup (`cgroup_array`: its
/// kernel lookup returns -EOPNOTSUPP, and userspace receives -ENOTSUPP
/// because the map ops define no `map_fd_sys_lookup_elem` — see
/// `probe_refused_lookup` in `scripts/dump-owned-bpf-maps.py`); a
/// refused cell holds no bytes
/// for the decoder, so it skips the value-length check — but it still
/// counts, and its key still scans and must be exactly `key_len`
/// bytes. The caller gates the count on the map kind (only
/// `cgroup_array` may refuse): a refused cell is unscanned surface,
/// not a pass. The blob shape is exact (one `error` string key): the
/// strerror text itself is a glibc fact, not a kernel fact, so it is
/// never asserted. Per-CPU `values` must be non-empty (an empty array
/// contributes zero bytes and would pass thin); full
/// possible-CPU-set parity stays out of scope (the cell carries no
/// possible-CPU metadata). Strict shape otherwise (mirrors
/// `normalize_map_dump`): an unknown field fails the caller, so a
/// dump the cell cannot decode fails closed instead of passing thin.
///
/// The typed decode result: every decoded byte, the number of map cells
/// (entries) decoded, and the refused-cell count with the lookup error
/// strings bpftool reported. The strings stay diagnostic text; the shape
/// check above remains the strict gate.
struct KeysizeCanaryJsonDump {
    bytes: Vec<u8>,
    cells: usize,
    refused: usize,
    refusal_errors: Vec<String>,
}

fn keysize_canary_json_dump_cells(
    dump: &[u8],
    key_len: usize,
    value_len: usize,
) -> Result<KeysizeCanaryJsonDump> {
    let parsed: serde_json::Value =
        serde_json::from_slice(dump).context("KEYCANARY: map dump is not JSON")?;
    let entries = parsed
        .as_array()
        .context("KEYCANARY: map dump is not an array")?;
    let mut out = Vec::new();
    let mut cells = 0usize;
    let mut refused = 0usize;
    let mut refusal_errors = Vec::new();
    for entry in entries {
        let object = entry
            .as_object()
            .context("KEYCANARY: map dump entry is not an object")?;
        if let Some(formatted) = object.get("formatted") {
            ensure!(
                formatted.is_object(),
                "KEYCANARY: map dump formatted section is not an object"
            );
        }
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        match keys.as_slice() {
            ["formatted", "key", "value"] | ["key", "value"] => {
                out.extend(keysize_canary_json_dump_sized_array(
                    &object["key"],
                    key_len,
                    "key",
                )?);
                if let Some(blob) = object["value"].as_object() {
                    let error_text = match (
                        blob.len(),
                        blob.get("error").and_then(serde_json::Value::as_str),
                    ) {
                        (1, Some(error)) => error,
                        _ => anyhow::bail!(
                            "KEYCANARY: map dump refused cell is not {{\"error\": str}}"
                        ),
                    };
                    refused += 1;
                    refusal_errors.push(error_text.to_string());
                } else {
                    out.extend(keysize_canary_json_dump_sized_array(
                        &object["value"],
                        value_len,
                        "value",
                    )?);
                }
            }
            ["formatted", "key", "values"] | ["key", "values"] => {
                out.extend(keysize_canary_json_dump_sized_array(
                    &object["key"],
                    key_len,
                    "key",
                )?);
                let rows = object["values"]
                    .as_array()
                    .context("KEYCANARY: map dump values is not an array")?;
                ensure!(
                    !rows.is_empty(),
                    "KEYCANARY: map dump per-CPU values are empty"
                );
                for row in rows {
                    let row = row
                        .as_object()
                        .context("KEYCANARY: map dump per-CPU row is not an object")?;
                    ensure!(
                        row.len() == 2 && row.contains_key("cpu") && row.contains_key("value"),
                        "KEYCANARY: map dump per-CPU row is not {{cpu, value}}"
                    );
                    ensure!(
                        row["cpu"]
                            .as_u64()
                            .is_some_and(|cpu| cpu <= u64::from(u32::MAX)),
                        "KEYCANARY: map dump per-CPU row has no u32 cpu"
                    );
                    out.extend(keysize_canary_json_dump_sized_array(
                        &row["value"],
                        value_len,
                        "value",
                    )?);
                }
            }
            _ => anyhow::bail!("KEYCANARY: map dump entry has unexpected fields: {keys:?}"),
        }
        cells += 1;
    }
    Ok(KeysizeCanaryJsonDump {
        bytes: out,
        cells,
        refused,
        refusal_errors,
    })
}

/// Whether the marker appears in any decoded key/value cell of one
/// `-j` dump, plus the refused-cell count. Runs beside the text scan
/// (which covers BTF `formatted` ASCII); a dump that is not decodable
/// fails the caller. `key_len`/`value_len` are the map's
/// `bytes_key`/`bytes_value` widths; the caller gates `refused` on
/// the map kind.
fn keysize_canary_json_dump_marked(
    dump: &[u8],
    key_len: usize,
    value_len: usize,
) -> Result<(bool, usize)> {
    let decoded = keysize_canary_json_dump_cells(dump, key_len, value_len)?;
    Ok((keysize_canary_scan(&decoded.bytes), decoded.refused))
}

/// The refused-cell gate: refused cells are legitimate on exactly one
/// map kind. `cgroup_array` has a kernel lookup that returns
/// -EOPNOTSUPP, while userspace receives -ENOTSUPP because the map ops
/// define no `map_fd_sys_lookup_elem`; its dumps therefore carry
/// per-cell refusal blobs by kernel design. Any other kind with a
/// refused cell is unscanned surface hiding behind a "dumped" label
/// and fails the caller.
fn keysize_canary_refused_gate(kind: &str, refused: usize) -> Result<()> {
    ensure!(
        refused == 0 || kind == "cgroup_array",
        "KEYCANARY: {refused} refused cells on a {kind} map: only cgroup_array may refuse lookups"
    );
    Ok(())
}

/// The distinct refusal texts in stable order, for the failure context.
/// They are bpftool/glibc diagnostic strings, never asserted as kernel
/// facts; carrying them through only makes a refusal cause visible.
fn keysize_canary_refusal_errors_text(errors: &[String]) -> String {
    let unique: std::collections::BTreeSet<&str> = errors.iter().map(String::as_str).collect();
    unique.into_iter().collect::<Vec<_>>().join("; ")
}

/// Whether an empty dump can be the true state of this map kind. Hash
/// family maps legitimately drain to zero entries (for example PAUSE_PIDS
/// after its authorization is removed), and program arrays are sparse
/// slots (STACK_GUARD is deliberately never populated). Plain and
/// per-CPU arrays enumerate every index and therefore cannot validly
/// dump zero cells. The scan-level aggregate still requires at least one
/// scanned cell across every owned map.
fn keysize_canary_kind_may_dump_empty(kind: &str) -> bool {
    matches!(
        kind,
        "hash" | "percpu_hash" | "lru_hash" | "lru_percpu_hash" | "prog_array"
    )
}

/// Verify one raw `bpftool -j` map dump against everything the live cell
/// needs from it, without command or process I/O: the map must have both
/// widths in the same `map list` snapshot, its text and decoded cells must
/// not carry the marker, every row must decode at those widths, refusals
/// must pass the kind gate, and a kind that cannot validly be empty must
/// decode at least one map cell. Returns the decoded cell count. A refused
/// non-`cgroup_array` cell fails once — no retry — with bpftool's refusal
/// text in the message so a lookup-time churn race is distinguishable from
/// an unexplained refusal.
fn keysize_canary_verify_map_dump(
    name: &str,
    id: u32,
    kind: &str,
    dump: &[u8],
    widths: Option<(usize, usize)>,
) -> Result<usize> {
    let (key_len, value_len) = widths.with_context(|| {
        format!("KEYCANARY: owned map {name} ({id}/{kind}) has no key/value widths in the map list")
    })?;
    ensure!(
        !keysize_canary_scan_map_dump(dump),
        "KEYCANARY: canary marker leaked into BPF map {name} ({id}/{kind})"
    );
    let decoded = keysize_canary_json_dump_cells(dump, key_len, value_len).with_context(|| {
        format!("KEYCANARY: cannot decode the BPF map {name} ({id}/{kind}) dump")
    })?;
    keysize_canary_refused_gate(kind, decoded.refused).with_context(|| {
        format!(
            "KEYCANARY: BPF map {name} ({id}/{kind}) refused {} cell lookups (lookup errors: {})",
            decoded.refused,
            keysize_canary_refusal_errors_text(&decoded.refusal_errors)
        )
    })?;
    ensure!(
        decoded.cells > 0 || keysize_canary_kind_may_dump_empty(kind),
        "KEYCANARY: BPF map {name} ({id}/{kind}) decoded zero cells on a kind that cannot validly be empty"
    );
    ensure!(
        !keysize_canary_scan(&decoded.bytes),
        "KEYCANARY: canary marker leaked into BPF map {name} ({id}/{kind}) cells"
    );
    Ok(decoded.cells)
}

/// The scan-level verdict. Individual hash-family maps may be empty as
/// their true state, and program arrays may be empty as sparse state, but
/// a scan with no dumped maps, no `EVIDENCE_START` dump, or zero scanned
/// cells proves nothing and must not pass. Refused entries carry no value
/// bytes, so they do not count as scanned cells in the total.
fn keysize_canary_scan_verdict(dumped: &[String], cells: u64, refused: u64) -> Result<()> {
    ensure!(
        !dumped.is_empty(),
        "KEYCANARY: no BPF maps dumped for the observer: refusing a vacuous scan"
    );
    ensure!(
        keysize_canary_dumped_covers_evidence_start(dumped),
        "KEYCANARY: EVIDENCE_START is missing from the dumped maps: {dumped:?}"
    );
    let scanned = cells.checked_sub(refused).with_context(|| {
        format!("KEYCANARY: refused cells ({refused}) exceed decoded cells ({cells})")
    })?;
    ensure!(
        scanned > 0,
        "KEYCANARY: scanned zero cells across all owned BPF maps (decoded={cells}, refused={refused}): refusing a vacuous scan"
    );
    Ok(())
}

/// The live hex positive-control input: the marker hex-encoded in
/// `bpftool -j` cell layout. The text passes cannot read this encoding
/// (pinned below), so the control proves the JSON decode path live.
const KEYSIZE_CANARY_JSON_HEX_CONTROL: &[u8] = br#"[{"key": ["0x00"], "value": ["0x4b", "0x33", "0x59", "0x53", "0x31", "0x5a", "0x33", "0x43", "0x41", "0x4e", "0x41", "0x52", "0x59", "0x21"]}]"#;

/// Positive control, unit side: the scanner finds an injected marker in
/// an otherwise clean report copy. If this fails, the live scan is
/// vacuous and the cell must fail.
#[test]
fn keysize_canary_scanner_finds_an_injected_marker() {
    let clean = br#"{"object_observations":{"status":"populated","key_operations":[]}}"#;
    assert!(
        !keysize_canary_scan(clean),
        "the scanner is silent on a clean report"
    );
    let mut injected = clean.to_vec();
    injected.extend_from_slice(b" ");
    injected.extend_from_slice(KEYSIZE_CANARY_MARKER);
    assert!(
        keysize_canary_scan(&injected),
        "the scanner finds an injected marker"
    );
}

/// The scanner pins the marker spelling: a truncated or mistyped marker
/// is not the canary and must not match.
#[test]
fn keysize_canary_scanner_pins_the_marker_spelling() {
    assert_eq!(KEYSIZE_CANARY_MARKER, b"K3YS1Z3CANARY!");
    assert!(!keysize_canary_scan(b"K3YS1Z3CANARY"), "truncated");
    assert!(!keysize_canary_scan(b"K3YS1Z3CANARX!"), "mistyped");
    assert!(keysize_canary_scan(b"xxK3YS1Z3CANARY!yy"), "embedded");
}

/// The map-dump scanner is silent on a clean bpftool-style hex dump
/// and finds marker bytes in every dump encoding: BTF-decoded ASCII,
/// spaced lowercase hex, and uppercase hex across line breaks.
#[test]
fn keysize_canary_map_dump_scanner_finds_every_dump_encoding() {
    let clean = b"key: 00 00 00 00  value:\n01 00 00 00 00 00 00 00";
    assert!(
        !keysize_canary_scan_map_dump(clean),
        "silent on a clean hex dump"
    );
    assert!(
        !keysize_canary_scan_map_dump(b""),
        "silent on an empty dump"
    );
    assert!(
        !keysize_canary_scan_map_dump(b"key: 4b 33"),
        "silent on a short dump"
    );
    let ascii = b"value: { .buf = \"K3YS1Z3CANARY!\" }";
    assert!(
        keysize_canary_scan_map_dump(ascii),
        "finds BTF-decoded ASCII"
    );
    // K3YS1Z3CANARY! as spaced lowercase hex (one line and wrapped).
    let hex = b"key: 00 00 00 00  value: 4b 33 59 53 31 5a 33 43 41 4e 41 52 59 21";
    assert!(keysize_canary_scan_map_dump(hex), "finds spaced hex");
    let wrapped = b"value:\n4B 33 59 53 31 5A 33 43\n41 4E 41 52 59 21\n00 00 00 00";
    assert!(
        keysize_canary_scan_map_dump(wrapped),
        "finds wrapped uppercase hex"
    );
    // A truncated hex tail (13 of 14 bytes) is not the marker.
    let short = b"value: 4b 33 59 53 31 5a 33 43 41 4e 41 52 59";
    assert!(
        !keysize_canary_scan_map_dump(short),
        "a 13-byte hex tail does not match"
    );
}

/// The `-j` decoder finds the marker in raw cells, hex-string or
/// decimal-int: bpftool versions differ (mirrors `_raw_bytes` in
/// `scripts/dump-owned-bpf-maps.py`), so both encodings decode.
#[test]
fn keysize_canary_json_dump_scanner_finds_marker_in_raw_cells() {
    let hex = br#"[{"key": ["0x00", "0x00"], "value": ["0x4b", "0x33", "0x59", "0x53", "0x31", "0x5a", "0x33", "0x43", "0x41", "0x4e", "0x41", "0x52", "0x59", "0x21"], "formatted": {"key": 0, "value": {}}}]"#;
    assert!(
        keysize_canary_json_dump_marked(hex, 2, 14).unwrap().0,
        "finds the marker in 0x-hex cells beside formatted output"
    );
    let decimal =
        br#"[{"key": [0, 0], "value": [75, 51, 89, 83, 49, 90, 51, 67, 65, 78, 65, 82, 89, 33]}]"#;
    assert!(
        keysize_canary_json_dump_marked(decimal, 2, 14).unwrap().0,
        "finds the marker in decimal-int cells"
    );
    let in_key = br#"[{"key": ["0x4b", "0x33", "0x59", "0x53", "0x31", "0x5a", "0x33", "0x43", "0x41", "0x4e", "0x41", "0x52", "0x59", "0x21"], "value": ["0x00"]}]"#;
    assert!(
        keysize_canary_json_dump_marked(in_key, 14, 1).unwrap().0,
        "finds the marker in key cells too"
    );
    let upper = br#"[{"key": ["0x00"], "value": ["0x4B", "0x33", "0x59", "0x53", "0x31", "0x5A", "0x33", "0x43", "0x41", "0x4E", "0x41", "0x52", "0x59", "0x21"]}]"#;
    assert!(
        keysize_canary_json_dump_marked(upper, 1, 14).unwrap().0,
        "finds the marker in uppercase hex digits"
    );
}

/// The `-j` decoder reads per-CPU `values` rows, not just `value`.
#[test]
fn keysize_canary_json_dump_scanner_finds_marker_in_percpu_values() {
    let dump = br#"[{"key": ["0x00", "0x00", "0x00", "0x00"], "values": [{"cpu": 0, "value": ["0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]}, {"cpu": 1, "value": ["0x4b", "0x33", "0x59", "0x53", "0x31", "0x5a", "0x33", "0x43", "0x41", "0x4e", "0x41", "0x52", "0x59", "0x21"]}]}]"#;
    assert!(
        keysize_canary_json_dump_marked(dump, 4, 14).unwrap().0,
        "finds the marker in the second CPU row"
    );
    let clean = br#"[{"key": ["0x00"], "values": [{"cpu": 0, "value": ["0x00"]}]}]"#;
    assert!(
        !keysize_canary_json_dump_marked(clean, 1, 1).unwrap().0,
        "silent on clean per-CPU rows"
    );
}

/// Empty per-CPU values fail closed (tier-1 F1): a `values: []`
/// entry contributes zero value bytes, so accepting it would pass an
/// unscanned entry thin. The oracle rejects it (`malformed per-CPU
/// values` in `scripts/dump-owned-bpf-maps.py`); full
/// possible-CPU-set parity stays out of scope (the cell carries no
/// possible-CPU metadata).
#[test]
fn keysize_canary_json_dump_scanner_rejects_empty_percpu_values() {
    assert!(
        keysize_canary_json_dump_marked(br#"[{"key": ["0x00"], "values": []}]"#, 1, 1).is_err(),
        "empty per-CPU values fail closed"
    );
    assert!(
        keysize_canary_json_dump_marked(
            br#"[{"key": ["0x00"], "values": [], "formatted": {"key": 0, "value": {}}}]"#,
            1,
            1
        )
        .is_err(),
        "empty per-CPU values fail closed beside formatted output"
    );
}

/// The `-j` decoder is silent on clean cells and on empty dumps (an
/// empty map dumps `[]`, which is clean, not malformed).
#[test]
fn keysize_canary_json_dump_scanner_is_silent_on_clean_dumps() {
    let clean =
        br#"[{"key": ["0x00"], "value": ["0x00", "0x01"]}, {"key": ["0x01"], "value": [2, 3]}]"#;
    assert!(
        !keysize_canary_json_dump_marked(clean, 1, 2).unwrap().0,
        "silent on clean hex and decimal cells"
    );
    assert!(
        !keysize_canary_json_dump_marked(b"[]", 1, 1).unwrap().0,
        "silent on an empty map dump"
    );
}

/// The `-j` decoder fails closed: every malformed shape errors, so a
/// dump the cell cannot decode fails the cell instead of passing thin.
/// Plain (non-`-j`) dumps are not JSON, so a `-j` regression fails here
/// rather than silently text-scanning.
#[test]
fn keysize_canary_json_dump_scanner_fails_closed_on_malformed_dumps() {
    // Not JSON at all, and valid JSON of the wrong shape.
    assert!(keysize_canary_json_dump_marked(b"not json", 1, 1).is_err());
    assert!(keysize_canary_json_dump_marked(br#"{"key": []}"#, 1, 1).is_err());
    assert!(keysize_canary_json_dump_marked(b"[42]", 1, 1).is_err());
    // A plain-text dump (the `-j` flag dropped) is not JSON: fail closed.
    let plain = b"key: 00 00 00 00  value: 4b 33 59 53 31 5a 33 43 41 4e 41 52 59 21";
    assert!(keysize_canary_json_dump_marked(plain, 1, 1).is_err());
    // Entries with unexpected fields, and rows that are not {cpu, value}.
    assert!(keysize_canary_json_dump_marked(br#"[{"key": ["0x00"]}]"#, 1, 1).is_err());
    assert!(
        keysize_canary_json_dump_marked(
            br#"[{"key": ["0x00"], "value": ["0x00"], "extra": []}]"#,
            1,
            1
        )
        .is_err()
    );
    assert!(
        keysize_canary_json_dump_marked(
            br#"[{"key": ["0x00"], "value": ["0x00"], "formatted": []}]"#,
            1,
            1
        )
        .is_err()
    );
    assert!(
        keysize_canary_json_dump_marked(br#"[{"key": ["0x00"], "values": [{"cpu": 0}]}]"#, 1, 1)
            .is_err()
    );
    assert!(
        keysize_canary_json_dump_marked(
            br#"[{"key": ["0x00"], "values": [{"cpu": -1, "value": ["0x00"]}]}]"#,
            1,
            1
        )
        .is_err()
    );
    // Cells that are not bytes.
    for bad in [
        br#"[{"key": ["0x00"], "value": ["0xZZ"]}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": ["0x4"]}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": ["0x4b00"]}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": ["0X4B"]}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": ["75"]}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": [""]}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": [256]}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": [-1]}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": [true]}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": "0x00"}]"#.as_slice(),
    ] {
        assert!(
            keysize_canary_json_dump_marked(bad, 1, 1).is_err(),
            "malformed cell fails closed: {}",
            String::from_utf8_lossy(bad)
        );
    }
}

/// The `-j` decoder accepts refused cells: a `value` that is exactly
/// `{"error": "<strerror>"}` carries no bytes (the kernel refused the
/// lookup), but the entry key still scans and a marked key still fails.
/// The blob shape is exact; anything else dict-shaped fails closed.
#[test]
fn keysize_canary_json_dump_scanner_accepts_refused_cells() {
    let refused =
        br#"[{"key": ["0x00", "0x00", "0x00", "0x00"], "value": {"error": "Unknown error 524"}}]"#;
    assert!(
        !keysize_canary_json_dump_marked(refused, 4, 4).unwrap().0,
        "a refused cell with a clean key is clean"
    );
    let marked_key = br#"[{"key": ["0x4b", "0x33", "0x59", "0x53", "0x31", "0x5a", "0x33", "0x43", "0x41", "0x4e", "0x41", "0x52", "0x59", "0x21"], "value": {"error": "Unknown error 524"}}]"#;
    assert!(
        keysize_canary_json_dump_marked(marked_key, 14, 4)
            .unwrap()
            .0,
        "a refused cell with a marked key still fails"
    );
    let mixed = br#"[{"key": ["0x00"], "value": {"error": "Unknown error 524"}}, {"key": ["0x01"], "value": ["0x4b", "0x33", "0x59", "0x53", "0x31", "0x5a", "0x33", "0x43", "0x41", "0x4e", "0x41", "0x52", "0x59", "0x21"]}]"#;
    assert!(
        keysize_canary_json_dump_marked(mixed, 1, 14).unwrap().0,
        "a marked readable cell beside a refused cell still fails"
    );
    // Dict-shaped values that are not exactly {"error": str} fail closed.
    for bad in [
        br#"[{"key": ["0x00"], "value": {"error": 524}}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": {"error": "x", "extra": 1}}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": {"errno": 524}}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": {}}]"#.as_slice(),
        br#"[{"key": ["0x00"], "value": 42}]"#.as_slice(),
    ] {
        assert!(
            keysize_canary_json_dump_marked(bad, 1, 1).is_err(),
            "a malformed refused cell fails closed: {}",
            String::from_utf8_lossy(bad)
        );
    }
}

/// The `-j` decoder counts refused cells: the count the live loop
/// gates on the map kind. Readable cells never count, refused cells
/// always do — an uncounted refusal would be unscanned surface
/// passing as clean.
#[test]
fn keysize_canary_json_dump_scanner_counts_refused_cells() {
    let clean = br#"[{"key": ["0x00"], "value": ["0x00"]}]"#;
    assert_eq!(
        keysize_canary_json_dump_marked(clean, 1, 1).unwrap(),
        (false, 0),
        "readable cells count zero refusals"
    );
    assert_eq!(
        keysize_canary_json_dump_marked(b"[]", 1, 1).unwrap(),
        (false, 0),
        "an empty dump counts zero refusals"
    );
    // Two refused cgroup_array-shaped entries (4-byte keys, the real
    // fd-array widths) count two.
    let two = br#"[{"key": ["0x00", "0x00", "0x00", "0x00"], "value": {"error": "Unknown error 524"}}, {"key": ["0x01", "0x00", "0x00", "0x00"], "value": {"error": "Unknown error 524"}}]"#;
    assert_eq!(
        keysize_canary_json_dump_marked(two, 4, 4).unwrap(),
        (false, 2),
        "every refused entry counts"
    );
    let mixed = br#"[{"key": ["0x00"], "value": {"error": "Unknown error 524"}}, {"key": ["0x01"], "value": ["0x00"]}]"#;
    assert_eq!(
        keysize_canary_json_dump_marked(mixed, 1, 1).unwrap(),
        (false, 1),
        "a readable cell beside a refused cell does not count"
    );
}
