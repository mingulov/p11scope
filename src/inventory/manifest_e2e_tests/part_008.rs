
/// The refused-cell gate admits refusals on exactly one map kind: a
/// refused cell on any other kind is unscanned surface hiding behind
/// a "dumped" label (a hash map whose every lookup failed would pass
/// unscanned and still count as dumped, including `EVIDENCE_START`).
#[test]
fn keysize_canary_refused_gate_admits_only_cgroup_array_refusals() {
    for kind in [
        "hash",
        "lru_hash",
        "array",
        "prog_array",
        "percpu_hash",
        "percpu_array",
        "ringbuf",
        "task_storage",
    ] {
        assert!(
            keysize_canary_refused_gate(kind, 1).is_err(),
            "{kind} with a refused cell fails closed"
        );
        assert!(
            keysize_canary_refused_gate(kind, 64).is_err(),
            "{kind} with many refused cells fails closed"
        );
        assert!(
            keysize_canary_refused_gate(kind, 0).is_ok(),
            "{kind} with zero refusals passes"
        );
    }
    for refused in [0, 1, 64] {
        assert!(
            keysize_canary_refused_gate("cgroup_array", refused).is_ok(),
            "cgroup_array with {refused} refusals passes"
        );
    }
    // The kind match is exact: a near-miss spelling does not pass.
    assert!(keysize_canary_refused_gate("CGROUP_ARRAY", 1).is_err());
    assert!(keysize_canary_refused_gate("cgroup_array ", 1).is_err());
    assert!(keysize_canary_refused_gate("", 1).is_err());
}

/// The pure per-dump verifier wires the kind gate into the live path:
/// a refused hash cell fails once (no retry), with the map identity and
/// bpftool's refusal text in the error so a lookup-time churn race is
/// diagnosable. The same refusal shape remains legitimate on exactly
/// `cgroup_array` and counts as one decoded entry, not one scanned cell.
#[test]
fn keysize_canary_verify_map_dump_rejects_refused_cells_off_cgroup_array() {
    let dump = br#"[{"key": ["0x00", "0x00", "0x00", "0x00"], "value": {"error": "No such file or directory"}}]"#;
    let error = keysize_canary_verify_map_dump("EVIDENCE_START", 9, "hash", dump, Some((4, 4)))
        .unwrap_err();
    let error = format!("{error:#}");
    assert!(
        error.contains("EVIDENCE_START (9/hash)"),
        "the map identity is missing: {error}"
    );
    assert!(
        error.contains("1 refused cells on a hash map"),
        "the kind gate is missing: {error}"
    );
    assert!(
        error.contains("No such file or directory"),
        "the refusal text is missing: {error}"
    );
    assert_eq!(
        keysize_canary_verify_map_dump("CGROUP_FILTER", 7, "cgroup_array", dump, Some((4, 4)))
            .unwrap(),
        1,
        "a cgroup_array refusal is admitted and counts as a decoded entry, not a scanned cell"
    );
}

/// The pure verifier owns the live width lookup: a map absent from the
/// width table cannot have its rows length-checked, so it errors before
/// decoding instead of passing thin.
#[test]
fn keysize_canary_verify_map_dump_rejects_absent_widths() {
    let dump = br#"[{"key": ["0x00"], "value": ["0x00"]}]"#;
    let error =
        keysize_canary_verify_map_dump("EVIDENCE_START", 9, "hash", dump, None).unwrap_err();
    let error = format!("{error:#}");
    assert!(
        error.contains("EVIDENCE_START (9/hash) has no key/value widths"),
        "unexpected error: {error}"
    );
}

/// The pure verifier returns the number of decoded map cells. It refuses
/// an all-empty plain-array dump (arrays enumerate every index) while
/// accepting an all-empty hash or program-array dump as a true empty or
/// sparse map. The scan-level verdict refuses zero scanned cells in total,
/// so every map dumping `[]` still fails the live cell.
#[test]
fn keysize_canary_verify_map_dump_counts_cells_and_checks_empty_dumps() {
    let dump =
        br#"[{"key": ["0x00"], "value": ["0x00", "0x01"]}, {"key": ["0x01"], "value": [2, 3]}]"#;
    assert_eq!(
        keysize_canary_verify_map_dump("EVIDENCE_START", 9, "hash", dump, Some((1, 2))).unwrap(),
        2,
        "two decoded entries count as two cells"
    );
    let error =
        keysize_canary_verify_map_dump("COUNTERS", 9, "array", b"[]", Some((1, 1))).unwrap_err();
    assert!(
        format!("{error:#}").contains("decoded zero cells"),
        "unexpected error: {error:#}"
    );
    assert_eq!(
        keysize_canary_verify_map_dump("PAUSE_PIDS", 10, "hash", b"[]", Some((1, 1))).unwrap(),
        0,
        "an empty hash-family dump is a true empty map, not a malformed dump"
    );
    assert_eq!(
        keysize_canary_verify_map_dump("STACK_GUARD", 11, "prog_array", b"[]", Some((4, 4)))
            .unwrap(),
        0,
        "an empty program array is sparse empty state, not a malformed dump"
    );
}

/// The scan-level verdict is an exact table: the dumped-list check comes
/// first, `EVIDENCE_START` coverage comes before the total, and the total
/// counts only scanned cells (`cells - refused`). An empty hash-family or
/// program-array dump can be true state, but if every map dumps empty the
/// scan is vacuous; likewise, refusals alone prove nothing because they
/// carry no value bytes.
#[test]
fn keysize_canary_scan_verdict_exact_table() {
    let verdict = |dumped: &[String], cells: u64, refused: u64| {
        keysize_canary_scan_verdict(dumped, cells, refused).map_err(|error| format!("{error:#}"))
    };
    let evidence = || vec!["EVIDENCE_START (9)".to_string()];
    let no_evidence = || vec!["PAUSE_PIDS (10)".to_string()];
    let cases = [
        (
            vec![],
            7,
            0,
            Err("KEYCANARY: no BPF maps dumped for the observer: refusing a vacuous scan"
                .to_string()),
        ),
        (
            no_evidence(),
            0,
            0,
            Err("KEYCANARY: EVIDENCE_START is missing from the dumped maps: [\"PAUSE_PIDS (10)\"]"
                .to_string()),
        ),
        (
            no_evidence(),
            1,
            0,
            Err("KEYCANARY: EVIDENCE_START is missing from the dumped maps: [\"PAUSE_PIDS (10)\"]"
                .to_string()),
        ),
        (
            evidence(),
            0,
            0,
            Err("KEYCANARY: scanned zero cells across all owned BPF maps (decoded=0, refused=0): refusing a vacuous scan"
                .to_string()),
        ),
        (
            evidence(),
            2,
            2,
            Err("KEYCANARY: scanned zero cells across all owned BPF maps (decoded=2, refused=2): refusing a vacuous scan"
                .to_string()),
        ),
        (
            evidence(),
            1,
            2,
            Err("KEYCANARY: refused cells (2) exceed decoded cells (1)".to_string()),
        ),
        (evidence(), 1, 0, Ok(())),
        (evidence(), 3, 2, Ok(())),
    ];
    for (dumped, cells, refused, expected) in cases {
        assert_eq!(
            verdict(&dumped, cells, refused),
            expected,
            "dumped={dumped:?} cells={cells} refused={refused}"
        );
    }
}

/// The empty-dump kind classification is an exact accept/reject table:
/// hash-family maps may be genuinely empty and program arrays may be
/// sparse; enumerated arrays and every unknown kind fail closed.
#[test]
fn keysize_canary_empty_kind_table_is_exact() {
    const EXPECTED: &[(&str, bool)] = &[
        ("hash", true),
        ("percpu_hash", true),
        ("lru_hash", true),
        ("lru_percpu_hash", true),
        ("prog_array", true),
        ("array", false),
        ("percpu_array", false),
        ("cgroup_array", false),
        ("ringbuf", false),
        ("unknown_kind", false),
    ];
    let actual: Vec<(&str, bool)> = EXPECTED
        .iter()
        .map(|(kind, _)| (*kind, keysize_canary_kind_may_dump_empty(kind)))
        .collect();
    assert_eq!(actual.as_slice(), EXPECTED);
}

/// The verifier wires both marker scans into the live per-dump path: the
/// text scan covers BTF `formatted` ASCII, while the decoded-cell scan
/// covers hex byte cells the text scan cannot read.
#[test]
fn keysize_canary_verify_map_dump_rejects_marked_text_and_cells() {
    let formatted = br#"[{"key": ["0x00"], "value": ["0x00"], "formatted": {"key": 0, "value": "K3YS1Z3CANARY!"}}]"#;
    assert!(
        keysize_canary_verify_map_dump("EVIDENCE_START", 9, "hash", formatted, Some((1, 1)))
            .is_err(),
        "a marker in formatted text fails the dump"
    );
    assert!(
        keysize_canary_verify_map_dump(
            "EVIDENCE_START",
            9,
            "hash",
            KEYSIZE_CANARY_JSON_HEX_CONTROL,
            Some((1, 14))
        )
        .is_err(),
        "a marker in decoded hex cells fails the dump"
    );
}

/// The `-j` decoder enforces exact key/value lengths (the map's
/// `bytes_key`/`bytes_value`): a short or long row is a dump the
/// cell cannot trust. Refused entries still check the key (their
/// keys scan) and skip the value length (they carry no bytes).
#[test]
fn keysize_canary_json_dump_scanner_enforces_exact_cell_lengths() {
    // Keys: too short and too long.
    assert!(
        keysize_canary_json_dump_marked(br#"[{"key": ["0x00"], "value": ["0x00"]}]"#, 2, 1)
            .is_err(),
        "a short key fails closed"
    );
    assert!(
        keysize_canary_json_dump_marked(br#"[{"key": ["0x00", "0x01"], "value": ["0x00"]}]"#, 1, 1)
            .is_err(),
        "a long key fails closed"
    );
    // Values: too short and too long.
    assert!(
        keysize_canary_json_dump_marked(br#"[{"key": ["0x00"], "value": ["0x00"]}]"#, 1, 2)
            .is_err(),
        "a short value fails closed"
    );
    assert!(
        keysize_canary_json_dump_marked(br#"[{"key": ["0x00"], "value": ["0x00", "0x01"]}]"#, 1, 1)
            .is_err(),
        "a long value fails closed"
    );
    // A wrong length in the second entry fails too, not just the first.
    assert!(
        keysize_canary_json_dump_marked(
            br#"[{"key": ["0x00"], "value": ["0x00"]}, {"key": ["0x01"], "value": ["0x01", "0x02"]}]"#,
            1,
            1
        )
        .is_err(),
        "a long value in the second entry fails closed"
    );
    // Per-CPU rows: the row value must be exactly value_len.
    assert!(
        keysize_canary_json_dump_marked(
            br#"[{"key": ["0x00"], "values": [{"cpu": 0, "value": ["0x00", "0x01"]}]}]"#,
            1,
            1
        )
        .is_err(),
        "a long per-CPU row value fails closed"
    );
    assert!(
        keysize_canary_json_dump_marked(
            br#"[{"key": ["0x00", "0x00"], "values": [{"cpu": 0, "value": ["0x00"]}]}]"#,
            1,
            1
        )
        .is_err(),
        "a long per-CPU entry key fails closed"
    );
    // Refused entries: the key length still binds, the value length is
    // vacuous (no bytes were returned).
    assert!(
        keysize_canary_json_dump_marked(
            br#"[{"key": ["0x00"], "value": {"error": "Unknown error 524"}}]"#,
            4,
            4
        )
        .is_err(),
        "a short refused-entry key fails closed"
    );
    assert_eq!(
        keysize_canary_json_dump_marked(
            br#"[{"key": ["0x00", "0x00", "0x00", "0x00"], "value": {"error": "Unknown error 524"}}]"#,
            4,
            4096
        )
        .unwrap(),
        (false, 1),
        "a refused entry skips the value length"
    );
}

/// Why the cell dumps with `-j`: a BTF plain-text dump renders retained
/// marker bytes as formatted decimals, which the text passes cannot
/// read — while the same bytes in `-j` raw cells decode and match.
/// This pins the hole `-j` closes: reverting to plain dumps hides this
/// leak shape from the text scan.
#[test]
fn keysize_canary_btf_decimal_rendering_hides_the_marker_from_the_text_scanner() {
    let decimal = b"value: { .bytes = [75, 51, 89, 83, 49, 90, 51, 67, 65, 78, 65, 82, 89, 33] }";
    assert!(
        !keysize_canary_scan_map_dump(decimal),
        "the text passes miss decimal-rendered marker bytes"
    );
    let cells = br#"[{"key": ["0x00"], "value": [75, 51, 89, 83, 49, 90, 51, 67, 65, 78, 65, 82, 89, 33]}]"#;
    assert!(
        keysize_canary_json_dump_marked(cells, 1, 14).unwrap().0,
        "the -j decoder finds the same bytes as raw cells"
    );
}

/// The live hex positive-control fragment is found through the JSON
/// path and missed by the text passes, so the live control is
/// load-bearing on the decoder: a dead decoder fails the cell.
#[test]
fn keysize_canary_json_hex_control_fragment_pins_the_live_hex_control() {
    assert!(
        keysize_canary_json_dump_marked(KEYSIZE_CANARY_JSON_HEX_CONTROL, 1, 14)
            .unwrap()
            .0,
        "the decoder finds the control fragment"
    );
    assert!(
        !keysize_canary_scan_map_dump(KEYSIZE_CANARY_JSON_HEX_CONTROL),
        "the text passes cannot read the control fragment"
    );
}

/// Probe the REAL fixture source: compile `keysize_canary.c` with its
/// `main` renamed and dump 4x64 guard bytes (tags 1-4), 32 message
/// bytes and a geometry line. Returns the 288 payload bytes plus the
/// `MARK`/`FRAME` trailer. Any drift between this probe and the live
/// workload build fails loudly here first.
fn keysize_canary_c_probe() -> Result<(Vec<u8>, String)> {
    let source = std::fs::read_to_string(keysize_canary_source())?;
    let renamed = source.replacen("int main(int argc", "int fixture_main(int argc", 1);
    ensure!(
        renamed != source && !renamed.contains("int main(int argc"),
        "the fixture main rename missed: probe needs exactly one main"
    );
    let dir = tempfile::tempdir()?;
    let dumper = dir.path().join("canary_probe.c");
    std::fs::write(
        &dumper,
        format!(
            "{renamed}\n\
             #include <stddef.h>\n\
             #include <stdio.h>\n\
             int main(void) {{\n\
                 unsigned char guard[GUARD_LEN];\n\
                 unsigned char msg[32];\n\
                 for (unsigned tag = 1; tag <= 4; tag++) {{\n\
                     fill_guard(guard, tag);\n\
                     if (fwrite(guard, 1, GUARD_LEN, stdout) != GUARD_LEN) return 1;\n\
                 }}\n\
                 fill_marked(msg, sizeof msg);\n\
                 if (fwrite(msg, 1, sizeof msg, stdout) != sizeof msg) return 1;\n\
                 printf(\"MARK %s\\n\", CANARY_MARK);\n\
                 printf(\n\
                     \"FRAME siglen=%zu post=%zu size=%zu\\n\",\n\
                     offsetof(struct sign_frame, siglen),\n\
                     offsetof(struct sign_frame, post),\n\
                     sizeof(struct sign_frame));\n\
                 return 0;\n\
             }}\n"
        ),
    )?;
    let binary = dir.path().join("canary_probe");
    let status = Command::new("cc")
        .args(["-O2"])
        // `-I tests/fixtures` serves the shared `pkcs11-types.h` the
        // copied probe source includes.
        .args(["-I", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")])
        .arg(&dumper)
        .arg("-o")
        .arg(&binary)
        .args(["-ldl", "-lpthread"])
        .status()
        .context("compiling the canary probe")?;
    ensure!(status.success(), "the canary probe build failed");
    let output = Command::new(&binary)
        .output()
        .context("running the canary probe")?;
    ensure!(
        output.status.success(),
        "the canary probe exited {}",
        output.status
    );
    ensure!(
        output.stdout.len() > 288,
        "the canary probe printed {} bytes, want 288 plus a trailer",
        output.stdout.len()
    );
    let payload = output.stdout[..288].to_vec();
    let trailer = String::from_utf8(output.stdout[288..].to_vec())?;
    Ok((payload, trailer))
}

/// The C guards carry no aliasing word: every 8-byte window of the
/// real fixture's guard and message bytes differs from the legitimate
/// RSA-2048 length and classifies outside it, full marker copies sit
/// at offsets 0/14/28/42 of every guard, and the S length cell sits
/// exactly between the guards. Kills re-introduction of a 256-valued
/// (or any verdict-passing) word anywhere in the planted payload.
#[test]
fn keysize_canary_c_guards_carry_no_aliasing_word() {
    use crate::keymeta::{EvidenceTag, SizeDetail, SizeOutcome, classify_size};

    const RSA_SHA256_PKCS: u64 = 0x40; // CKM_SHA256_RSA_PKCS, the workload mechanism
    const RSA2048: SizeOutcome = SizeOutcome::Inferred(SizeDetail::Rsa {
        size_class: Some(2048),
        modulus_bytes: 256,
    });
    let (payload, trailer) = keysize_canary_c_probe().unwrap();
    let mut lines = trailer.lines();
    assert_eq!(
        lines.next().unwrap(),
        format!("MARK {}", String::from_utf8_lossy(KEYSIZE_CANARY_MARKER)),
        "the C marker spelling matches the Rust scanner"
    );
    let frame = lines.next().unwrap();
    let geometry: Vec<usize> = frame
        .split_whitespace()
        .skip(1)
        .map(|field| field.split('=').nth(1).unwrap().parse().unwrap())
        .collect();
    assert_eq!(
        geometry.as_slice(),
        &[64, 72, 680],
        "siglen sits between the guards (pre ends at 64, post starts at 72): {frame}"
    );
    // Guards (4x64) plus the marked message (32): every window fails.
    assert_eq!(payload.len(), 4 * 64 + 32);
    for (index, guard) in payload[..4 * 64].as_chunks::<64>().0.iter().enumerate() {
        let intact: Vec<usize> = (0..=64 - KEYSIZE_CANARY_MARKER.len())
            .filter(|off| &guard[*off..*off + KEYSIZE_CANARY_MARKER.len()] == KEYSIZE_CANARY_MARKER)
            .collect();
        assert_eq!(
            intact.as_slice(),
            &[0, 14, 28, 42],
            "guard {index} keeps four intact marker copies"
        );
        assert!(
            keysize_canary_scan(guard),
            "guard {index} trips the bulk scanner"
        );
    }
    for (offset, window) in payload.windows(8).enumerate() {
        // Windows straddling two dumped regions mix unrelated bytes;
        // the live reads never span regions, so only in-region
        // windows count. Regions: guards at 0..256, message at 256..288.
        let end = offset + 8;
        let in_region = (offset < 256 && end <= 256) || offset >= 256;
        if !in_region {
            continue;
        }
        let word = u64::from_le_bytes(window.try_into().unwrap());
        assert_ne!(
            word, 256,
            "guard word 256 at offset {offset} aliases RSA-2048"
        );
        for tag in [EvidenceTag::SignOutput, EvidenceTag::VerifyInput] {
            assert_ne!(
                classify_size(Some(RSA_SHA256_PKCS), tag, word),
                RSA2048,
                "guard word {word} at offset {offset} classifies RSA-2048 via {tag:?}"
            );
        }
    }
}

/// Parse the canary LEDGER: (signs, verifies) with the C_Sign/C_Verify
/// attempt cross-check, so a short run cannot pass as clean.
fn keysize_canary_ledger_counts(transcript: &str) -> Result<(u64, u64)> {
    for line in transcript.lines() {
        let Some(payload) = line.strip_prefix("LEDGER ") else {
            continue;
        };
        let ledger: serde_json::Value = serde_json::from_str(payload).context("LEDGER json")?;
        ensure!(
            ledger.get("complete").and_then(serde_json::Value::as_bool) == Some(true),
            "LEDGER is incomplete"
        );
        let key_ops = ledger
            .get("key_operations")
            .context("LEDGER key_operations")?;
        let signs = key_ops
            .get("signs")
            .and_then(serde_json::Value::as_u64)
            .context("LEDGER key_operations.signs")?;
        let verifies = key_ops
            .get("verifies")
            .and_then(serde_json::Value::as_u64)
            .context("LEDGER key_operations.verifies")?;
        let functions = ledger
            .get("functions")
            .and_then(serde_json::Value::as_array)
            .context("LEDGER functions")?;
        for (name, want) in [("C_Sign", signs), ("C_Verify", verifies)] {
            let attempts: u64 = functions
                .iter()
                .filter(|entry| entry.get("name").and_then(serde_json::Value::as_str) == Some(name))
                .map(|entry| {
                    entry
                        .get("attempts")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0)
                })
                .sum();
            ensure!(
                attempts == want,
                "LEDGER {name} attempts {attempts} disagree with {want}"
            );
        }
        ensure!(
            signs == 3 && verifies == 3,
            "LEDGER is short: {signs}/{verifies}"
        );
        return Ok((signs, verifies));
    }
    anyhow::bail!("no LEDGER line in the workload transcript")
}

#[test]
fn keysize_canary_ledger_parser_accepts_the_full_ledger() {
    let transcript = "READY pid=1\nSENTINEL marker=K3YS1Z3CANARY! signs=3 verifies=3\nLEDGER {\"schema\":\"p11scope/public-cli-ledger/v2\",\"pid\":1,\"complete\":true,\"functions\":[{\"name\":\"C_SignInit\",\"attempts\":3,\"successful\":3},{\"name\":\"C_Sign\",\"attempts\":3,\"successful\":3},{\"name\":\"C_VerifyInit\",\"attempts\":3,\"successful\":3},{\"name\":\"C_Verify\",\"attempts\":3,\"successful\":3}],\"key_operations\":{\"label\":\"k\",\"signs\":3,\"verifies\":3}}\n";
    assert_eq!(keysize_canary_ledger_counts(transcript).unwrap(), (3, 3));
}

#[test]
fn keysize_canary_ledger_parser_rejects_a_short_run() {
    let transcript = "LEDGER {\"schema\":\"p11scope/public-cli-ledger/v2\",\"pid\":1,\"complete\":true,\"functions\":[{\"name\":\"C_Sign\",\"attempts\":2},{\"name\":\"C_Verify\",\"attempts\":2}],\"key_operations\":{\"label\":\"k\",\"signs\":2,\"verifies\":2}}\n";
    let error = keysize_canary_ledger_counts(transcript).unwrap_err();
    assert!(
        format!("{error:#}").contains("short"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_ledger_parser_rejects_attempt_count_mismatch() {
    let transcript = "LEDGER {\"schema\":\"p11scope/public-cli-ledger/v2\",\"pid\":1,\"complete\":true,\"functions\":[{\"name\":\"C_Sign\",\"attempts\":2},{\"name\":\"C_Verify\",\"attempts\":3}],\"key_operations\":{\"label\":\"k\",\"signs\":3,\"verifies\":3}}\n";
    let error = keysize_canary_ledger_counts(transcript).unwrap_err();
    assert!(
        format!("{error:#}").contains("C_Sign attempts 2 disagree with 3"),
        "unexpected error: {error:#}"
    );
}

/// Judge `object_observations` for the canary run: exact sign accounting
/// with RSA-2048 from `sign_output` (the S-protocol length published),
/// plus exact verify accounting with RSA-2048 from `verify_input` (the
/// V-protocol length published). Both lengths must publish or the run is
/// vacuous: a silent length path would pass the marker scan trivially.
/// The verify half mirrors the shared sign judge clause for clause
/// (family, kind, modulus, completions, race-bucket accounting), so a
/// payload-sourced verify length fails here, not just in the scan.
fn judge_keysize_canary_observations(
    observations: &serde_json::Value,
    ledger_signs: u64,
    ledger_verifies: u64,
) -> Result<String> {
    // Signs reuse the shared sizes judge verbatim (exact accounting plus
    // RSA-2048 from `sign_output`, with its own reject suite), so the
    // S-protocol half of this verdict adds no unpinned clauses.
    let sign_verdict = judge_key_sizes_observations(observations, ledger_signs)?;
    let rows = observations
        .get("key_operations")
        .and_then(serde_json::Value::as_array)
        .context("key_operations rows")?;
    let verify_rows: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|row| {
            row.get("category").and_then(serde_json::Value::as_str) == Some("verify")
                && row
                    .get("completed")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
                    > 0
        })
        .collect();
    let unknown = observations
        .get("unknown_key_operations")
        .and_then(serde_json::Value::as_array)
        .context("unknown_key_operations")?;
    let mut unknown_done = 0u64;
    for bucket in unknown.iter().filter(|bucket| {
        bucket.get("category").and_then(serde_json::Value::as_str) == Some("verify")
    }) {
        let reason = bucket
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .context("unknown verify reason")?;
        ensure!(
            reason == "key_join_lost" || reason == "unbound",
            "KEYCANARY: unknown verify bucket {reason} is not a known race bucket"
        );
        unknown_done += bucket
            .get("completed")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
    }
    let rows_done: u64 = verify_rows
        .iter()
        .map(|row| {
            row.get("completed")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        })
        .sum();
    ensure!(
        rows_done > 0,
        "KEYCANARY: no verify landed in a key row (vacuous V-protocol)"
    );
    ensure!(
        rows_done + unknown_done == ledger_verifies,
        "KEYCANARY: observer-vs-ledger verify mismatch: rows {rows_done} + unknown {unknown_done} != ledger {ledger_verifies}"
    );
    for row in &verify_rows {
        let completed = row
            .get("completed")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let object = row.get("object").and_then(serde_json::Value::as_u64);
        let family = row
            .get("inferred_family")
            .context("verify row inferred_family")?;
        ensure!(
            family.get("status").and_then(serde_json::Value::as_str) == Some("inferred"),
            "KEYCANARY: object {object:?} family status is {}, want inferred",
            family.get("status").unwrap_or(&serde_json::Value::Null)
        );
        ensure!(
            family.get("value").and_then(serde_json::Value::as_str) == Some("rsa"),
            "KEYCANARY: object {object:?} family value is not rsa: {family}"
        );
        ensure!(
            family
                .get("completions")
                .and_then(serde_json::Value::as_u64)
                == Some(completed),
            "KEYCANARY: object {object:?} family completions disagree with completed {completed}: {family}"
        );
        let size = row
            .get("inferred_size")
            .context("verify row inferred_size")?;
        ensure!(
            size.get("status").and_then(serde_json::Value::as_str) == Some("inferred"),
            "KEYCANARY: object {object:?} size status is {}, want inferred",
            size.get("status").unwrap_or(&serde_json::Value::Null)
        );
        let detail = size.get("detail").context("verify size detail")?;
        ensure!(
            detail.get("kind").and_then(serde_json::Value::as_str) == Some("rsa"),
            "KEYCANARY: object {object:?} size kind is not rsa: {detail}"
        );
        ensure!(
            detail.get("size_class").and_then(serde_json::Value::as_u64) == Some(2048),
            "KEYCANARY: object {object:?} size_class is not 2048: {detail}"
        );
        ensure!(
            detail
                .get("modulus_bytes")
                .and_then(serde_json::Value::as_u64)
                == Some(256),
            "KEYCANARY: object {object:?} modulus_bytes is not 256: {detail}"
        );
        ensure!(
            detail.get("evidence").and_then(serde_json::Value::as_str) == Some("verify_input"),
            "KEYCANARY: object {object:?} size evidence is not verify_input: {detail}"
        );
        ensure!(
            size.get("completions").and_then(serde_json::Value::as_u64) == Some(completed),
            "KEYCANARY: object {object:?} size completions disagree with completed {completed}: {size}"
        );
    }
    Ok(format!(
        "{sign_verdict} verifies={rows_done} vunknown={unknown_done}"
    ))
}

#[test]
fn keysize_canary_judge_accepts_sign_and_verify_rows() {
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
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": 3},
                "inferred_size": {
                    "status": "inferred",
                    "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "verify_input"},
                    "completions": 3,
                },
            },
        ],
        "unknown_key_operations": [],
    });
    assert_eq!(
        judge_keysize_canary_observations(&observations, 3, 3).unwrap(),
        "rows=3 unknown=0 total=3 size=rsa2048 verifies=3 vunknown=0"
    );
}

#[test]
fn keysize_canary_judge_accepts_verify_with_a_race_bucket() {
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
            {"category": "verify", "completed": 1, "reason": "key_join_lost"},
        ],
    });
    assert_eq!(
        judge_keysize_canary_observations(&observations, 3, 3).unwrap(),
        "rows=3 unknown=0 total=3 size=rsa2048 verifies=2 vunknown=1"
    );
}

#[test]
fn keysize_canary_judge_rejects_a_missing_verify_row() {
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
        "unknown_key_operations": [],
    });
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("no verify landed"),
        "unexpected error: {error:#}"
    );
}

fn keysize_canary_verify_case(size: serde_json::Value, completed: u64) -> serde_json::Value {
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
                "inferred_family": {"status": "inferred", "value": "rsa", "completions": completed},
                "inferred_size": size,
            },
        ],
        "unknown_key_operations": [],
    })
}

#[test]
fn keysize_canary_judge_rejects_an_unsized_verify_row() {
    let observations = keysize_canary_verify_case(
        serde_json::json!({"status": "unknown", "detail": null, "completions": 0}),
        3,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("size status is")
            && format!("{error:#}").contains("want inferred"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_a_wrong_verify_size_class() {
    let observations = keysize_canary_verify_case(
        serde_json::json!({
            "status": "inferred",
            "detail": {"kind": "rsa", "size_class": 3072, "modulus_bytes": 384, "evidence": "verify_input"},
            "completions": 3,
        }),
        3,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("size_class is not 2048"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_a_wrong_verify_evidence() {
    let observations = keysize_canary_verify_case(
        serde_json::json!({
            "status": "inferred",
            "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "sign_output"},
            "completions": 3,
        }),
        3,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("size evidence is not verify_input"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn keysize_canary_judge_rejects_a_wrong_verify_kind() {
    let observations = keysize_canary_verify_case(
        serde_json::json!({
            "status": "inferred",
            "detail": {"kind": "ec", "size_class": 2048, "modulus_bytes": 256, "evidence": "verify_input"},
            "completions": 3,
        }),
        3,
    );
    let error = judge_keysize_canary_observations(&observations, 3, 3).unwrap_err();
    assert!(
        format!("{error:#}").contains("size kind is not rsa"),
        "unexpected error: {error:#}"
    );
}
