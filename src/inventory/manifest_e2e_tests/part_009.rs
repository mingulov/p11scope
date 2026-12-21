
#[test]
fn keysize_canary_judge_rejects_a_wrong_verify_modulus() {
    let observations = keysize_canary_verify_case(
        serde_json::json!({
            "status": "inferred",
            "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 384, "evidence": "verify_input"},
            "completions": 3,
        }),
        3,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("modulus_bytes is not 256"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_short_verify_accounting() {
    let observations = keysize_canary_verify_case(
        serde_json::json!({
            "status": "inferred",
            "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "verify_input"},
            "completions": 2,
        }),
        2,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("rows 2 + unknown 0 != ledger 3"),
        "unexpected error: {error:#}"
    );
}

fn keysize_canary_verify_case_with_family(
    family: serde_json::Value,
    size_completions: u64,
    completed: u64,
) -> serde_json::Value {
    serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
            {
                "category": "verify",
                "completed": completed,
                "object": 4,
                "inferred_family": family,
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "verify_input"},
                    "completions": size_completions,
                },
            },
        ],
        "unknown_key_operations": [],
    })
}

#[test]
fn keysize_canary_judge_rejects_an_uninferred_verify_family() {
    let observations = keysize_canary_verify_case_with_family(
        serde_json::json!({"status": "unknown", "value": null, "completions": 0}),
        3,
        3,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("family status is")
            && format!("{error:#}").contains("want inferred"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_a_verify_row_without_inferred_keys() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
            {
                "category": "verify",
                "completed": 3,
                "object": 4,
            },
        ],
        "unknown_key_operations": [],
    });
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("verify row inferred_family"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_a_verify_size_without_detail() {
    let observations = keysize_canary_verify_case(
        serde_json::json!({"status": "inferred", "completions": 3}),
        3,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("verify size detail"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_a_wrong_verify_family() {
    let observations = keysize_canary_verify_case_with_family(
        serde_json::json!({"status": "inferred", "value": "ec", "completions": 3}),
        3,
        3,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("family value is not rsa"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_verify_family_completions_mismatch() {
    let observations = keysize_canary_verify_case_with_family(
        serde_json::json!({"status": "inferred", "value": "rsa", "completions": 2}),
        3,
        3,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("family completions disagree"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_verify_size_completions_mismatch() {
    let observations = keysize_canary_verify_case_with_family(
        serde_json::json!({"status": "inferred", "value": "rsa", "completions": 3}),
        2,
        3,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("size completions disagree"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_a_non_race_verify_bucket() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
            {
                "category": "verify",
                "completed": 2,
                "object": 4,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 2},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "verify_input"},
                    "completions": 2,
                },
            },
        ],
        "unknown_key_operations": [
            {"category": "verify", "completed": 1, "reason": "metadata_unknown"},
        ],
    });
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("not a known race bucket"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_an_all_unknown_verify_run() {
    let observations = serde_json::json!({
        "status": "populated",
        "key_operations": [
            {
                "category": "sign",
                "completed": 3,
                "object": 3,
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [
            {"category": "verify", "completed": 3, "reason": "unbound"},
        ],
    });
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("no verify landed"),
        "unexpected error: {error:#}"
    );
}

/// `map_id:` values in one fdinfo file's text: the BPF maps one held
/// descriptor pins. Pure parser over text so the unit test pins it
/// without a live process.
fn keysize_canary_map_ids_in_fdinfo(text: &str) -> Vec<u32> {
    text.lines()
        .filter_map(|line| line.strip_prefix("map_id:"))
        .filter_map(|id| id.trim().parse::<u32>().ok())
        .collect()
}

/// BPF map ids owned by a live process: every `map_id:` in its
/// `/proc/<pid>/fdinfo`, deduplicated. Unreadable entries (a closing
/// descriptor racing the scan) are skipped; a dead process yields no
/// directory and fails the caller.
fn keysize_canary_owned_map_ids(pid: u32) -> Result<Vec<u32>> {
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{pid}/fdinfo"))
        .with_context(|| format!("KEYCANARY: /proc/{pid}/fdinfo is unreadable"))?
    {
        let Ok(text) = std::fs::read_to_string(entry?.path()) else {
            continue;
        };
        ids.extend(keysize_canary_map_ids_in_fdinfo(&text));
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// (id, name, type) for every entry of `bpftool map list -j`: one
/// call classifies the whole owned set, so the scan stays inside the
/// observer's capture window. Unnamed maps read `<unnamed>`; entries
/// without an id or a type fail the caller.
fn keysize_canary_listed_identities(listed: &[u8]) -> Result<Vec<(u32, String, String)>> {
    let parsed: serde_json::Value =
        serde_json::from_slice(listed).context("KEYCANARY: bpftool map list output is not JSON")?;
    let entries = parsed
        .as_array()
        .context("KEYCANARY: bpftool map list is not an array")?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let id = entry
            .get("id")
            .and_then(serde_json::Value::as_u64)
            .and_then(|id| u32::try_from(id).ok())
            .context("KEYCANARY: map list entry has no id")?;
        let name = entry
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("<unnamed>")
            .to_string();
        let kind = entry
            .get("type")
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("KEYCANARY: map {id} list entry has no type"))?
            .to_string();
        out.push((id, name, kind));
    }
    Ok(out)
}

/// (id, `bytes_key`, `bytes_value`) for every entry of `bpftool map
/// list -j`: the exact cell widths the dump decoder enforces per
/// map. Strict like the oracle's `snapshot_map_metadata` in
/// `scripts/dump-owned-bpf-maps.py` (every entry must carry a u32
/// id, `bytes_key` and `bytes_value`): a map whose widths are
/// unknown is a map whose dump cannot be length-checked, so the
/// entry fails the caller. Parsed beside the identities above
/// (same document, same ids); the live loop looks both up per id.
fn keysize_canary_listed_lengths(listed: &[u8]) -> Result<Vec<(u32, usize, usize)>> {
    let parsed: serde_json::Value =
        serde_json::from_slice(listed).context("KEYCANARY: bpftool map list output is not JSON")?;
    let entries = parsed
        .as_array()
        .context("KEYCANARY: bpftool map list is not an array")?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let id = entry
            .get("id")
            .and_then(serde_json::Value::as_u64)
            .and_then(|id| u32::try_from(id).ok())
            .context("KEYCANARY: map list entry has no id")?;
        let width = |field: &str| {
            entry
                .get(field)
                .and_then(serde_json::Value::as_u64)
                .and_then(|width| u32::try_from(width).ok())
                .and_then(|width| usize::try_from(width).ok())
                .with_context(|| format!("KEYCANARY: map {id} list entry has no u32 {field}"))
        };
        out.push((id, width("bytes_key")?, width("bytes_value")?));
    }
    Ok(out)
}

/// The owned-map scan result: dumped (and scanned) maps, ringbufs the
/// kernel cannot dump, identity task storage the kernel cannot dump,
/// the scanned dump bytes, the decoded entry count (including refused
/// entries), and the refused-cell count with the maps that refused. Only
/// names and counts ever print;
/// dump contents stay in 0600 scratch files.
struct KeysizeCanaryMapScan {
    dumped: Vec<String>,
    rings: Vec<String>,
    task_storage: Vec<String>,
    bytes: u64,
    cells: u64,
    refused: u64,
    refused_maps: Vec<String>,
}

/// Audited undumpable task storage, by bpftool-visible name.
/// Task-keyed maps are undumpable by bpftool; they hold minted identity
/// and epoch words only (no byte buffers) — `THREAD_OWNER` is the
/// identity/lease/counter struct (`crates/ebpf/native/task_owner.h`,
/// no length cell and no payload buffer),
/// `TASK_COOKIE`/`TASK_COOKIE_B`/`ROOT_AFFILIATION` are single minted
/// ticket words, `PROC_EPOCH` is the epoch record — so the cell lists
/// them instead of dumping. (`PROC_EPOCH` and `TASK_COOKIE` are read
/// through a pidfd by `record()`/`cookie()` in
/// `src/attach/instance.rs`; "undumpable" never meant "unread".) The
/// kernel truncates map names to 15 chars (`BPF_OBJ_NAME_LEN`), so
/// `ROOT_AFFILIATION` reads `ROOT_AFFILIATIO` (mirrors
/// `canonical_map_name` in `scripts/dump-owned-bpf-maps.py`). Anything
/// outside this allowlist — any other name, any other kind — dumps or
/// fails closed.
const KEYSIZE_CANARY_TASK_STORAGE_ALLOWLIST: &[&str] = &[
    "TASK_COOKIE",
    "TASK_COOKIE_B",
    "THREAD_OWNER",
    "ROOT_AFFILIATIO",
    "PROC_EPOCH",
];

/// True only for an audited undumpable task-storage map: the kind must
/// be `task_storage` and the bpftool-visible name must be allowlisted.
/// An unknown task-storage name fails the caller, never joins the
/// exclusion.
fn keysize_canary_is_audited_task_storage(name: &str, kind: &str) -> bool {
    kind == "task_storage" && KEYSIZE_CANARY_TASK_STORAGE_ALLOWLIST.contains(&name)
}

/// The length stash must be among the dumped maps: without
/// `EVIDENCE_START` the map scan never covered the surface that holds
/// retained length cells, so the cell must fail, not pass thin.
fn keysize_canary_dumped_covers_evidence_start(dumped: &[String]) -> bool {
    dumped
        .iter()
        .any(|entry| entry.starts_with("EVIDENCE_START "))
}

/// Dump every dumpable BPF map owned by the live observer with
/// `bpftool -j` and scan each dump for the canary marker, as text (BTF
/// `formatted` ASCII) plus decoded raw cells (BTF renders retained
/// bytes as formatted decimals in plain dumps, which the text passes
/// cannot read). Every decoded cell row must be exactly the map's
/// `bytes_key`/`bytes_value` widths from `bpftool map list -j`.
/// Ringbufs (`EVENTS`/`DISCOVERY`/`INFO`) are not bpftool-dumpable;
/// the observer drains them into the scanned report, event log and
/// observer log, so they are listed, not dumped. The identity task
/// storage is likewise undumpable by bpftool and listed; it holds
/// minted identity and epoch words only (no byte buffers). Per-cell
/// lookup refusals are counted and gated on the map kind (only
/// `cgroup_array` may refuse); a bpftool dump refusal, an unaudited
/// task-storage name, an empty dump of a kind that cannot validly be
/// empty, zero scanned cells in total (decoded minus refused), an empty
/// dump list, a missing `EVIDENCE_START`, or a failed positive control
/// fails the cell: an
/// unscanned map is a hole, not a pass.
fn keysize_canary_scan_owned_maps(pid: u32, dump_dir: &Path) -> Result<KeysizeCanaryMapScan> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    const TAG: &str = "KEYCANARY";
    let ids = keysize_canary_owned_map_ids(pid)?;
    ensure!(
        !ids.is_empty(),
        "{TAG}: the observer (pid {pid}) holds no BPF maps to scan"
    );
    std::fs::create_dir_all(dump_dir)?;
    let mut dumped = Vec::new();
    let mut rings = Vec::new();
    let mut task_storage = Vec::new();
    let mut bytes = 0u64;
    let mut cells = 0u64;
    let mut refused = 0u64;
    let mut refused_maps = Vec::new();
    let mut combined = Vec::new();
    let list = Command::new("bpftool")
        .args(["map", "list", "-j"])
        .output()
        .context("KEYCANARY: spawning bpftool map list")?;
    ensure!(
        list.status.success(),
        "{TAG}: bpftool map list failed: {}",
        String::from_utf8_lossy(&list.stderr)
            .chars()
            .take(200)
            .collect::<String>()
    );
    let identities: std::collections::HashMap<u32, (String, String)> =
        keysize_canary_listed_identities(&list.stdout)?
            .into_iter()
            .map(|(id, name, kind)| (id, (name, kind)))
            .collect();
    let lengths: std::collections::HashMap<u32, (usize, usize)> =
        keysize_canary_listed_lengths(&list.stdout)?
            .into_iter()
            .map(|(id, key_len, value_len)| (id, (key_len, value_len)))
            .collect();
    for id in ids {
        let (name, kind) = identities.get(&id).with_context(|| {
            format!("{TAG}: owned map {id} vanished before the scan (the observer may have exited)")
        })?;
        if kind == "ringbuf" {
            rings.push(format!("{name} ({id})"));
            continue;
        }
        if kind == "task_storage" {
            ensure!(
                keysize_canary_is_audited_task_storage(name, kind),
                "{TAG}: task-storage map {name} ({id}) is outside the audited exclusion: refusing an unscanned map"
            );
            task_storage.push(format!("{name} ({id}/{kind})"));
            continue;
        }
        let dump = Command::new("bpftool")
            .args(["-j", "map", "dump", "id", &id.to_string()])
            .output()
            .context("KEYCANARY: spawning bpftool map dump")?;
        ensure!(
            dump.status.success(),
            "{TAG}: bpftool map dump id {id} ({name}/{kind}) refused: {}",
            String::from_utf8_lossy(&dump.stderr)
                .chars()
                .take(200)
                .collect::<String>()
        );
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dump_dir.join(format!("map-{id}.txt")))?
            .write_all(&dump.stdout)?;
        bytes += dump.stdout.len() as u64;
        let widths = lengths.get(&id).copied();
        let map_cells = keysize_canary_verify_map_dump(name, id, kind, &dump.stdout, widths)?;
        cells += map_cells as u64;
        // A successful verify proves a non-cgroup_array map had zero
        // refusals. Decode only the small cgroup_array dumps a second
        // time to report their admitted refusal count; the pure verifier
        // intentionally returns just the decoded-cell count.
        let map_refused = if kind == "cgroup_array" {
            let (key_len, value_len) = widths.with_context(|| {
                format!(
                    "{TAG}: owned map {name} ({id}/{kind}) has no key/value widths in the map list"
                )
            })?;
            keysize_canary_json_dump_cells(&dump.stdout, key_len, value_len)
                .with_context(|| {
                    format!("{TAG}: cannot recount the verified BPF map {name} ({id}/{kind}) dump")
                })?
                .refused
        } else {
            0
        };
        if map_refused > 0 {
            refused += map_refused as u64;
            refused_maps.push(format!("{name} ({id}/{kind}): {map_refused}"));
        }
        combined.extend_from_slice(&dump.stdout);
        dumped.push(format!("{name} ({id})"));
    }
    keysize_canary_scan_verdict(&dumped, cells, refused)?;
    combined.extend_from_slice(KEYSIZE_CANARY_MARKER);
    ensure!(
        keysize_canary_scan_map_dump(&combined),
        "{TAG}: map positive control failed: the scanner missed an injected marker"
    );
    // The control fragment is one key cell and fourteen value cells by
    // construction (pinned by the fragment test below).
    ensure!(
        keysize_canary_json_dump_marked(KEYSIZE_CANARY_JSON_HEX_CONTROL, 1, 14)?.0,
        "{TAG}: map hex positive control failed: the decoder missed hex-encoded marker cells"
    );
    Ok(KeysizeCanaryMapScan {
        dumped,
        rings,
        task_storage,
        bytes,
        cells,
        refused,
        refused_maps,
    })
}

#[test]
fn keysize_canary_fdinfo_parser_collects_map_ids() {
    let text = "pos:\t0\nflags:\t02000002\nmnt_id:\t12\nmap_type:\t1\nmap_id:\t7\nmemlock:\t4096\n";
    assert_eq!(keysize_canary_map_ids_in_fdinfo(text), vec![7]);
    let multi = "map_id:\t3\nmap_id:\t11\n";
    assert_eq!(keysize_canary_map_ids_in_fdinfo(multi), vec![3, 11]);
    assert!(keysize_canary_map_ids_in_fdinfo("pos:\t0\nflags:\t0\n").is_empty());
    assert!(keysize_canary_map_ids_in_fdinfo("map_id:\tnot-a-number\n").is_empty());
}

#[test]
fn keysize_canary_listed_identities_parse_the_map_list() {
    let list = br#"[{"id": 9, "type": "hash", "name": "EVIDENCE_START"},{"id": 4, "type": "ringbuf", "name": "EVENTS"},{"id": 2, "type": "array"}]"#;
    assert_eq!(
        keysize_canary_listed_identities(list).unwrap(),
        vec![
            (9, "EVIDENCE_START".to_string(), "hash".to_string()),
            (4, "EVENTS".to_string(), "ringbuf".to_string()),
            (2, "<unnamed>".to_string(), "array".to_string()),
        ]
    );
    assert!(keysize_canary_listed_identities(b"not json").is_err());
    assert!(keysize_canary_listed_identities(br#"{"id": 1}"#).is_err());
    assert!(keysize_canary_listed_identities(br#"[{"id": 1, "name": "X"}]"#).is_err());
    assert!(keysize_canary_listed_identities(br#"[{"type": "hash"}]"#).is_err());
}

#[test]
fn keysize_canary_listed_lengths_parse_key_and_value_widths() {
    let list = br#"[{"id": 9, "type": "hash", "name": "EVIDENCE_START", "bytes_key": 4, "bytes_value": 64},{"id": 4, "type": "ringbuf", "name": "EVENTS", "bytes_key": 0, "bytes_value": 0},{"id": 7, "type": "cgroup_array", "name": "CGROUP_FILTER", "bytes_key": 4, "bytes_value": 4}]"#;
    assert_eq!(
        keysize_canary_listed_lengths(list).unwrap(),
        vec![(9, 4, 64), (4, 0, 0), (7, 4, 4)]
    );
    // Widths are opaque u32s; anything missing or non-u32 fails the
    // caller.
    assert!(keysize_canary_listed_lengths(b"not json").is_err());
    assert!(keysize_canary_listed_lengths(br#"{"id": 1}"#).is_err());
    assert!(keysize_canary_listed_lengths(br#"[{"type": "hash"}]"#).is_err());
    for bad in [
        br#"[{"id": 1, "bytes_value": 4}]"#.as_slice(),
        br#"[{"id": 1, "bytes_key": 4}]"#.as_slice(),
        br#"[{"id": 1, "bytes_key": "4", "bytes_value": 4}]"#.as_slice(),
        br#"[{"id": 1, "bytes_key": 4, "bytes_value": -1}]"#.as_slice(),
        br#"[{"id": 1, "bytes_key": 4, "bytes_value": 4294967296}]"#.as_slice(),
        br#"[{"id": 1, "bytes_key": 4.0, "bytes_value": 4}]"#.as_slice(),
    ] {
        assert!(
            keysize_canary_listed_lengths(bad).is_err(),
            "a bad width fails closed: {}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn keysize_canary_evidence_start_cover_requires_the_stash() {
    let with = vec!["START (3)".to_string(), "EVIDENCE_START (9)".to_string()];
    assert!(keysize_canary_dumped_covers_evidence_start(&with));
    let without = vec!["START (3)".to_string(), "EVENTS (4)".to_string()];
    assert!(!keysize_canary_dumped_covers_evidence_start(&without));
    assert!(!keysize_canary_dumped_covers_evidence_start(&[]));
    // A prefix impostor (no blank after the name) does not count.
    let impostor = vec!["EVIDENCE_STARTERS (9)".to_string()];
    assert!(!keysize_canary_dumped_covers_evidence_start(&impostor));
}

#[test]
fn keysize_canary_task_storage_allowlist_admits_only_audited_maps() {
    // Every audited name joins the exclusion, with the exact kind.
    assert_eq!(KEYSIZE_CANARY_TASK_STORAGE_ALLOWLIST.len(), 5);
    for name in KEYSIZE_CANARY_TASK_STORAGE_ALLOWLIST {
        assert!(
            keysize_canary_is_audited_task_storage(name, "task_storage"),
            "{name} is audited and must be excludable"
        );
    }
    // An unknown task-storage name never joins: it fails the cell.
    for name in [
        "EVIL_STORAGE",
        "TASK_COOKIE_C",
        "THREAD_OWNERS",
        "ROOT_AFFILIATION",
        "root_affiliatio",
        "",
    ] {
        assert!(
            !keysize_canary_is_audited_task_storage(name, "task_storage"),
            "{name:?} is not audited and must fail closed"
        );
    }
    // An audited name of another kind dumps (or fails the cell trying).
    for kind in ["hash", "array", "ringbuf", "percpu_array", "prog_array"] {
        assert!(
            !keysize_canary_is_audited_task_storage("TASK_COOKIE", kind),
            "{kind} must not join the task-storage exclusion"
        );
    }
}

/// Task 4 privacy canary, live: `inventory --pid --capture native
/// --key-operations --key-sizes --manifest --verbose` over the
/// sentinel-guarded sign+verify workload. The S length cell and the V
/// buffers sit between pure repeated `K3YS1Z3CANARY!` guards; the cell
/// asserts the marker appears in none of the JSON report, the event
/// log, the verbose observer log or any dumpable owned BPF map (rings
/// drain into the scanned outputs; the identity task storage is
/// undumpable by bpftool and holds minted identity and epoch words
/// only; per-cell lookup refusals count and only `cgroup_array` may
/// refuse; every decoded row must match the map's `bytes_key` /
/// `bytes_value` widths), while both RSA-2048 sizes publish.
/// Needs an observer binary via `P11SCOPE_E2E_OBSERVER` or a `p11scope`
/// sibling of this test binary, plus `bpftool` for the map dumps.
/// Prints KEYCANARY lines. Root BPF lane, serial, about 80 seconds.
#[test]
#[ignore = "privileged: live key-sizes canary proves no sentinel payload byte reaches output, maps or logs"]
fn privileged_inventory_pid_key_sizes_canary_no_payload_leak() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build_with(
        &module,
        &keysize_canary_source(),
        "keysize_canary",
        "keycanary",
    )?;
    let outcome = keysize_canary_inner(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "KEYCANARY")
}

fn keysize_canary_inner(workload: &E2eWorkload, module: &str, observer: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;

    const TAG: &str = "KEYCANARY";
    let manifest = live_manifest(
        workload,
        module,
        KEYSIZE_CANARY_FUNCTIONS,
        "keycanary-live.json",
    )?;
    let out = workload.path("inv.json");
    let event_log = workload.path("events.jsonl");
    let gate = workload.path("gate");
    let workload_out = workload.path("keysize_canary.out");
    let observer_out = workload.path("observer.out");
    ensure!(!gate.exists(), "gate {} pre-exists", gate.display());
    let private_log = |path: &Path| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    };
    let workload_stderr = workload_out.with_extension("stderr");
    let mut target = E2eProcess {
        child: Command::new(&workload.ledger)
            .args([
                module,
                gate.to_str().context("gate path")?,
                "1234",
                "keysize-canary-key",
            ])
            .env("SOFTHSM2_CONF", &workload.conf)
            .env("MT_MIXED_HOLD", "1")
            .stdin(Stdio::null())
            .stdout(private_log(&workload_out)?)
            .stderr(private_log(&workload_stderr)?)
            .die_with_parent()
            .spawn()
            .context("spawning keysize_canary")?,
        out: workload_out.clone(),
        stderr: workload_stderr,
    };
    target.wait_for("READY ", Duration::from_secs(30))?;
    let pid = target.child.id();
    println!("{TAG} workload spawned pid={pid} gate={}", gate.display());
    let observer_log = std::fs::File::create(&observer_out)?;
    let mut command = Command::new(observer);
    command
        .args([
            "inventory",
            "--pid",
            &pid.to_string(),
            "--capture",
            "native",
            "--key-operations",
            "--key-sizes",
            "--manifest",
            manifest.to_str().context("manifest path")?,
            "--event-log",
            event_log.to_str().context("event log path")?,
            "--duration",
            "60",
            "--json",
            "--verbose",
            "-o",
            out.to_str().context("out path")?,
        ])
        .stdin(Stdio::null())
        .stdout(observer_log.try_clone()?)
        .stderr(observer_log)
        .die_with_parent();
    let mut child = command.spawn().context("spawning observer")?;
    println!("{TAG} observer spawned pid={}", child.id());
    let needle_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let active = std::fs::read_to_string(&observer_out).is_ok_and(|text| {
            text.lines()
                .any(|line| line.contains("native usage lane active"))
        });
        if active {
            break;
        }
        if let Some(status) = child.try_wait()? {
            anyhow::bail!(
                "the observer exited before the usage lane activated: {}",
                observer_evidence(&observer_out, &out, &format!("exited {status}"))
            );
        }
        target.ensure_alive("before the usage lane activated")?;
        ensure!(
            Instant::now() < needle_deadline,
            "usage lane never activated (observer pid={}): {}",
            child.id(),
            observer_evidence(&observer_out, &out, "still running")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let transcript = std::fs::read_to_string(&workload_out)?;
    mt_key_wait_matched(&event_log, &transcript, pid)?;
    std::fs::write(&gate, b"open\n")?;
    println!("{TAG} gate opened");
    target.wait_for("LEDGER ", Duration::from_secs(120))?;
    let transcript = std::fs::read_to_string(&workload_out)?;
    let (ledger_signs, ledger_verifies) = keysize_canary_ledger_counts(&transcript)?;
    ensure!(
        transcript
            .lines()
            .any(|line| line.starts_with("SENTINEL marker=K3YS1Z3CANARY!")),
        "the workload never planted the canary marker"
    );
    target.ensure_alive("after LEDGER before the owned-map scan")?;
    // The owned-map verdict, mid-flight: every dumpable map the live
    // observer owns is dumped with `bpftool -j` and scanned (text plus
    // decoded raw cells) while it still runs (maps die with the
    // process, so no post-stop dump exists). Rings are listed, not
    // dumped: they drain into the scanned outputs.
    let scan_started = Instant::now();
    let map_scan = keysize_canary_scan_owned_maps(child.id(), &workload.path("mapdumps"))?;
    println!(
        "{TAG} maps dumped={} rings={} taskstorage={} cells={} refused={} bytes={} secs={} rings=[{}] taskstorage=[{}] refusedmaps=[{}]",
        map_scan.dumped.len(),
        map_scan.rings.len(),
        map_scan.task_storage.len(),
        map_scan.cells,
        map_scan.refused,
        map_scan.bytes,
        scan_started.elapsed().as_secs(),
        map_scan.rings.join(", "),
        map_scan.task_storage.join(", "),
        map_scan.refused_maps.join(", ")
    );
    target.ensure_alive("after the owned-map scan before the observer stopped")?;
    let stop_deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        ensure!(
            Instant::now() < stop_deadline,
            "the observer did not stop: {}",
            observer_evidence(&observer_out, &out, "still running")
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    ensure!(
        status.success(),
        "the observer exited with {status}: {}",
        observer_evidence(&observer_out, &out, &format!("exited {status}"))
    );
    // The no-leak verdict: the marker appears in none of the three
    // observer surfaces (the observer log carries the verbose text
    // channel too). Each surface is scanned as raw bytes, so an
    // encoded leak still fails only when the raw marker is present.
    let report_bytes = std::fs::read(&out).context("observer report bytes")?;
    let event_bytes = std::fs::read(&event_log).context("event log bytes")?;
    let observer_bytes = std::fs::read(&observer_out).context("observer log bytes")?;
    for (name, bytes) in [
        ("report", &report_bytes),
        ("event log", &event_bytes),
        ("observer log", &observer_bytes),
    ] {
        ensure!(
            !keysize_canary_scan(bytes),
            "{TAG}: canary marker leaked into the {name} ({} bytes)",
            bytes.len()
        );
    }
    // Positive control on the live surfaces: the same scanner finds an
    // injected marker in the live report copy, so a real leak would fail.
    let mut injected = report_bytes.clone();
    injected.extend_from_slice(KEYSIZE_CANARY_MARKER);
    ensure!(
        keysize_canary_scan(&injected),
        "{TAG}: positive control failed: the scanner missed an injected marker"
    );
    // Lengths published: both RSA-2048 sizes, or the clean scan is vacuous.
    let report: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(&report_bytes).context("report utf8")?)
            .context("observer report json")?;
    let observations = report
        .get("object_observations")
        .context("object_observations")?;
    let verdict = judge_keysize_canary_observations(observations, ledger_signs, ledger_verifies)?;
    println!(
        "{TAG} {verdict} ledger={ledger_signs}/{ledger_verifies} scanned={}/{}/{} maps={}/{}/{}",
        report_bytes.len(),
        event_bytes.len(),
        observer_bytes.len(),
        map_scan.dumped.len(),
        map_scan.rings.len(),
        map_scan.task_storage.len(),
    );
    Ok(())
}
