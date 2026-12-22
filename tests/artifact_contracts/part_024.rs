/// Pin-omission proof prose must never again credit a bare merge with
/// observing the rejoin: rejoins are recorded at live-candidate commit,
/// projection merge, or final settle, and the fix5/fix6 rewrites moved
/// every site to the canonical committed-state-observation vocabulary. A
/// line-oriented grep missed one site split across a line break, so this
/// guard reduces every tracked text file to one lowercased word stream
/// (line breaks and comment markers vanish) and forbids the stale word
/// sequences anywhere, however wrapped. Qualified forms stay allowed: a
/// projection merge genuinely reads the committed store and latches entry
/// losses. `third-party/` and undecodable files are out of scope; so is
/// this file, which spells the forbidden sequences out as data below and
/// would otherwise match itself.
#[test]
fn pin_omission_proof_prose_carries_no_bare_merge_observer_claims() {
    let forbidden: &[&[&str]] = &[
        &["merge", "observed"],
        &["merge", "that", "observed"],
        &["merge", "saw"],
        &["merge", "whose", "plan"],
        &["last", "merge", "whose"],
        &["merge", "never", "heals"],
        &["merge", "observation"],
        &["merge", "observations"],
    ];
    let output = Command::new("git")
        .args(["ls-files", "-z"])
        .output()
        .expect("git ls-files must run from the package root");
    assert!(
        output.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut hits: Vec<String> = Vec::new();
    for chunk in output.stdout.split(|byte| *byte == 0) {
        if chunk.is_empty() {
            continue;
        }
        let path = String::from_utf8(chunk.to_vec()).expect("tracked paths must be UTF-8");
        if path.starts_with("third-party/")
            || path == "tests/artifact_contracts.rs"
            || path.starts_with("tests/artifact_contracts/part_")
        {
            continue;
        }
        let full = root.join(&path);
        if full
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            continue;
        }
        let bytes = match fs::read(&full) {
            Ok(bytes) => bytes,
            Err(error) => panic!("unreadable tracked file {path}: {error}"),
        };
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => continue,
        };
        // One word stream: a word is ASCII alphanumerics plus `_`, so
        // identifiers stay whole while every comment marker, line break,
        // and punctuation run between prose words vanishes.
        let mut tokens: Vec<(&str, usize)> = Vec::new();
        let mut start: Option<usize> = None;
        for (index, byte) in text.bytes().enumerate() {
            let word = byte.is_ascii_alphanumeric() || byte == b'_';
            if word && start.is_none() {
                start = Some(index);
            } else if !word && let Some(from) = start.take() {
                tokens.push((&text[from..index], from));
            }
        }
        if let Some(from) = start.take() {
            tokens.push((&text[from..], from));
        }
        let lower: Vec<String> = tokens
            .iter()
            .map(|(word, _)| word.to_ascii_lowercase())
            .collect();
        for sequence in forbidden {
            let Some(merge_at) = sequence.iter().position(|word| *word == "merge") else {
                continue;
            };
            if lower.len() < sequence.len() {
                continue;
            }
            for index in 0..=lower.len() - sequence.len() {
                let window = &lower[index..index + sequence.len()];
                let matches = window
                    .iter()
                    .zip(sequence.iter())
                    .all(|(got, want)| got == want);
                if !matches {
                    continue;
                }
                let before = index + merge_at;
                if before > 0
                    && (lower[before - 1] == "projection" || lower[before - 1] == "committed")
                {
                    continue;
                }
                let byte = tokens[index].1;
                let line = text[..byte].bytes().filter(|b| *b == b'\n').count() + 1;
                let from = index.saturating_sub(2);
                let to = (index + sequence.len() + 4).min(tokens.len());
                let snippet = tokens[from..to]
                    .iter()
                    .map(|(word, _)| *word)
                    .collect::<Vec<_>>()
                    .join(" ");
                hits.push(format!(
                    "{}:{}: [{}] {snippet}",
                    path,
                    line,
                    sequence.join(" ")
                ));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "stale bare-merge observer prose ({} site{}):\n{}",
        hits.len(),
        if hits.len() == 1 { "" } else { "s" },
        hits.join("\n")
    );
}
