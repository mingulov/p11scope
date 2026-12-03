//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::label` against frozen copies
//! of the in-tree logic at base `85a4fb307`.
//!
//! Each `oracle::` item is a verbatim copy of the in-tree source (only
//! the path is noted); the tests run the oracle and the crate on the
//! same inputs — transcribed in-tree unit-test vectors plus generated
//! hostile attr texts — and assert identical results.

use scopekit_hostenv::label as port;

// ---------------------------------------------------------------------------
// Frozen oracles (verbatim in-tree logic at 85a4fb307).
// ---------------------------------------------------------------------------

mod oracle {
    // src/process_access.rs:57
    pub fn parse_label(text: &str) -> Option<String> {
        let token = text.split_whitespace().next()?;
        if token.contains(':') {
            return None;
        }
        Some(token.to_string())
    }

    // src/process_access.rs:68
    pub fn is_unconfined(label: &str) -> bool {
        label == "unconfined"
    }

    // src/process_access.rs:74
    pub fn own_label() -> Option<String> {
        let text = std::fs::read_to_string("/proc/self/attr/apparmor/current")
            .or_else(|_| std::fs::read_to_string("/proc/self/attr/current"))
            .ok()?;
        parse_label(&text)
    }
}

// ---------------------------------------------------------------------------
// Harness.
// ---------------------------------------------------------------------------

/// Deterministic xorshift64 (no dependencies).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

// ---------------------------------------------------------------------------
// Differential tests.
// ---------------------------------------------------------------------------

#[test]
fn parse_matches_the_oracle_on_corpus() {
    // Transcribed vectors (process_access.rs tests).
    let corpus: &[(&str, Option<&str>)] = &[
        ("docker-default (enforce)\n", Some("docker-default")),
        ("p11scope-observer (enforce)", Some("p11scope-observer")),
        ("unconfined\n", Some("unconfined")),
        ("", None),
        ("   \n", None),
        ("unconfined_u:unconfined_r:unconfined_t:s0", None),
        // Edges around the first-token and colon rules.
        ("unconfined", Some("unconfined")),
        ("  docker-default\t(enforce)", Some("docker-default")),
        ("\t\n ", None),
        ("docker-default:foo (enforce)", None),
        (":foo", None),
        (":", None),
        ("a:b:c", None),
        ("docker-default note:with:colons", Some("docker-default")),
        ("profile (complain)", Some("profile")),
        ("//null-1 (enforce)", Some("//null-1")),
        ("(enforce)", Some("(enforce)")),
        ("a", Some("a")),
        ("é-profile (enforce)", Some("é-profile")),
        ("a\u{0}b c", Some("a\u{0}b")),
    ];
    for (text, expected) in corpus {
        let expected = expected.map(str::to_string);
        assert_eq!(oracle::parse_label(text), expected, "{text:?}");
        assert_eq!(port::parse_label(text), expected, "{text:?}");
    }
}

#[test]
fn parse_matches_the_oracle_on_generated() {
    let mut rng = Rng(0x1abe_1001);
    const PIECES: &[&str] = &[
        "docker-default",
        "unconfined",
        "p11scope-observer",
        "profile",
        "unconfined_u",
        "s0",
        ":",
        "::",
        "(",
        ")",
        "(enforce)",
        " ",
        "  ",
        "\t",
        "\n",
        "\u{a0}",
        "-",
        "_",
        "/",
        "é",
        "\u{0}",
    ];
    for round in 0..6000 {
        let mut text = String::new();
        let pieces = rng.below(6) as usize;
        for _ in 0..pieces {
            text.push_str(PIECES[rng.below(PIECES.len() as u64) as usize]);
        }
        assert_eq!(
            oracle::parse_label(&text),
            port::parse_label(&text),
            "round={round} {text:?}"
        );
    }
}

#[test]
fn unconfined_matches_the_oracle() {
    for label in [
        "unconfined",
        "docker-default",
        "unconfined-docker",
        "Unconfined",
        "UNCONFINED",
        "",
        " ",
        "unconfined\n",
        "unconfined ",
        " unconfined",
        "unconfine",
        "unconfinedd",
    ] {
        assert_eq!(
            oracle::is_unconfined(label),
            port::is_unconfined(label),
            "{label:?}"
        );
    }
    assert!(port::is_unconfined("unconfined"));
    let mut rng = Rng(0x1abe_1002);
    const PIECES: &[&str] = &[
        "unconfined",
        "un",
        "confined",
        "-",
        "_",
        " ",
        "U",
        "\n",
        "x",
    ];
    for round in 0..2000 {
        let mut label = String::new();
        let pieces = 1 + rng.below(4) as usize;
        for _ in 0..pieces {
            label.push_str(PIECES[rng.below(PIECES.len() as u64) as usize]);
        }
        assert_eq!(
            oracle::is_unconfined(&label),
            port::is_unconfined(&label),
            "round={round} {label:?}"
        );
    }
}

#[test]
fn live_own_label_matches_the_oracle_and_direct_reads() {
    assert_eq!(oracle::own_label(), port::own_label());
    let direct = std::fs::read_to_string("/proc/self/attr/apparmor/current")
        .or_else(|_| std::fs::read_to_string("/proc/self/attr/current"))
        .ok()
        .and_then(|text| port::parse_label(&text));
    assert_eq!(port::own_label(), direct);
    // The AppArmor file wins over the generic one when both exist; either
    // way the outcome is one of the two files' parses, never a mix.
    let apparmor = std::fs::read_to_string("/proc/self/attr/apparmor/current")
        .ok()
        .and_then(|text| port::parse_label(&text));
    if apparmor.is_some() {
        assert_eq!(port::own_label(), apparmor);
    }
}
