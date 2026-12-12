//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One privacy harness for both views of the wall. Each case compiles
//! with the pinned `rustc` under `--error-format=json` and asserts
//! EXACTLY ONE error with the exact expected code and primary span:
//! file name plus every coordinate (byte, line, column, start and end)
//! plus the covered source text. Moving the offending expression by a
//! byte or a line breaks the coordinates, so the expectations below
//! are position-pinned; a widened visibility compiles the probe (zero
//! errors); a cascaded second error breaks the count. The doc-tests on
//! [`Table`](crate::Table) and [`Metered`](crate::Metered) illustrate
//! the same failures but prove nothing: rustdoc ignores the error-code
//! labels on stable, so only this harness checks codes.
//!
//! The crate has no dependencies and no `env!`/`include!`, so direct
//! `rustc` invocations are faithful: in-crate cases compile
//! `src/lib.rs` with one probe cfg (`src/metered/probe.rs`), and
//! external cases compile a snippet against a freshly built rlib (no
//! `--extern` flags to drift, no cargo-in-cargo). `rustc` is found via
//! `$RUSTC`, then `PATH`, then the `rustc` beside `env!("CARGO")`.

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::OnceLock;

// ---------------------------------------------------------------------------
// Running rustc.
// ---------------------------------------------------------------------------

/// Candidate `rustc` binaries, most likely first.
fn rustc_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(rustc) = std::env::var_os("RUSTC") {
        candidates.push(PathBuf::from(rustc));
    }
    candidates.push(PathBuf::from("rustc"));
    candidates.push(
        PathBuf::from(env!("CARGO"))
            .with_file_name(format!("rustc{}", std::env::consts::EXE_SUFFIX)),
    );
    candidates
}

/// Run `rustc` with `args`, falling through the candidates on
/// not-found. Any other spawn error, and an exhausted list, panic:
/// a harness that cannot run the compiler must be red, not silent.
fn run_rustc(case: &str, args: &[String]) -> Output {
    let candidates = rustc_candidates();
    let mut last_error = None;
    for rustc in &candidates {
        let mut command = Command::new(rustc);
        command.args(args);
        match command.output() {
            Ok(output) => return output,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                last_error = Some(error);
            }
            Err(error) => panic!("{case}: cannot run {}: {error}", rustc.display()),
        }
    }
    panic!(
        "{case}: no rustc found (tried {}): {}",
        candidates
            .iter()
            .map(|c| c.display().to_string())
            .collect::<Vec<_>>()
            .join(", "),
        last_error.map(|e| e.to_string()).unwrap_or_default()
    );
}

/// Per-case scratch dir. Unique per process and case, so the parallel
/// cases never share an output file.
fn scratch_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "scopekit-privacy-wall-{}-{case}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("probe scratch dir");
    dir
}

// ---------------------------------------------------------------------------
// Minimal JSON: exactly what rustc diagnostics need (no new deps).
// ---------------------------------------------------------------------------

/// A JSON value. Numbers are always integers here; anything else is a
/// parse error (fail-closed: an unparsable line reds the case).
#[derive(Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        if let Json::Obj(fields) = self {
            fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            None
        }
    }

    fn as_str(&self) -> Option<&str> {
        if let Json::Str(text) = self {
            Some(text)
        } else {
            None
        }
    }

    fn as_u64(&self) -> Option<u64> {
        if let Json::Num(number) = self {
            Some(*number)
        } else {
            None
        }
    }

    fn as_bool(&self) -> Option<bool> {
        if let Json::Bool(bit) = self {
            Some(*bit)
        } else {
            None
        }
    }

    fn as_arr(&self) -> Option<&[Json]> {
        if let Json::Arr(items) = self {
            Some(items)
        } else {
            None
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(text: &'a str) -> Result<Json, String> {
        let mut parser = Self {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let value = parser.value(0)?;
        parser.ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("trailing bytes at {}", parser.pos));
        }
        Ok(value)
    }

    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Result<u8, String> {
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| format!("cut off at {}", self.pos))
    }

    fn eat(&mut self, want: u8) -> Result<(), String> {
        if self.peek()? == want {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("want {:?} at {}", want as char, self.pos))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 64 {
            return Err(format!("too deep at {}", self.pos));
        }
        self.ws();
        match self.peek()? {
            b'n' => self.lit("null", Json::Null),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'"' => Ok(Json::Str(self.string()?)),
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        other => {
                            return Err(format!(
                                "want , or ] at {}, got {:?}",
                                self.pos, other as char
                            ));
                        }
                    }
                }
            }
            b'{' => {
                self.pos += 1;
                let mut fields = Vec::new();
                self.ws();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(fields));
                }
                loop {
                    self.ws();
                    if self.peek()? != b'"' {
                        return Err(format!("want key at {}", self.pos));
                    }
                    let key = self.string()?;
                    self.ws();
                    self.eat(b':')?;
                    let val = self.value(depth + 1)?;
                    fields.push((key, val));
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(fields));
                        }
                        other => {
                            return Err(format!(
                                "want , or }} at {}, got {:?}",
                                self.pos, other as char
                            ));
                        }
                    }
                }
            }
            b'-' | b'0'..=b'9' => Ok(Json::Num(self.number()?)),
            other => Err(format!("value at {}, got {:?}", self.pos, other as char)),
        }
    }

    fn lit(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("want {word} at {}", self.pos))
        }
    }

    fn number(&mut self) -> Result<u64, String> {
        let start = self.pos;
        if self.peek()? == b'-' {
            return Err(format!("negative at {start}"));
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("digits at {start}"));
        }
        if self.bytes[start] == b'0' && self.pos - start > 1 {
            return Err(format!("leading zero at {start}"));
        }
        // Diagnostics carry no floats; refuse them fail-closed.
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'.' | b'e' | b'E') {
            return Err(format!("non-integer at {start}"));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("{e} at {start}"))?
            .parse::<u64>()
            .map_err(|e| format!("{e} at {start}"))
    }

    fn string(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            match self.peek()? {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    match self.peek()? {
                        b'"' => {
                            out.push('"');
                            self.pos += 1;
                        }
                        b'\\' => {
                            out.push('\\');
                            self.pos += 1;
                        }
                        b'/' => {
                            out.push('/');
                            self.pos += 1;
                        }
                        b'b' => {
                            out.push('\u{08}');
                            self.pos += 1;
                        }
                        b'f' => {
                            out.push('\u{0C}');
                            self.pos += 1;
                        }
                        b'n' => {
                            out.push('\n');
                            self.pos += 1;
                        }
                        b'r' => {
                            out.push('\r');
                            self.pos += 1;
                        }
                        b't' => {
                            out.push('\t');
                            self.pos += 1;
                        }
                        b'u' => {
                            self.pos += 1;
                            let high = self.hex4()?;
                            let scalar = if (0xD800..0xDC00).contains(&high) {
                                if self.bytes.get(self.pos..self.pos + 2) == Some(&b"\\u"[..]) {
                                    self.pos += 2;
                                    let low = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&low) {
                                        return Err(format!("lone high surrogate at {}", self.pos));
                                    }
                                    0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
                                } else {
                                    return Err(format!("lone high surrogate at {}", self.pos));
                                }
                            } else {
                                high
                            };
                            out.push(
                                char::from_u32(scalar)
                                    .ok_or_else(|| format!("bad scalar at {}", self.pos))?,
                            );
                        }
                        other => {
                            return Err(format!("escape {:?} at {}", other as char, self.pos));
                        }
                    }
                }
                byte if byte < 0x20 => return Err(format!("control at {}", self.pos)),
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|e| format!("{e} at {}", self.pos))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| format!("cut off at {}", self.pos))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(format!("cut off at {}", self.pos));
        }
        let word = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|e| format!("{e} at {}", self.pos))?;
        let value = u32::from_str_radix(word, 16).map_err(|_| format!("hex at {}", self.pos))?;
        self.pos += 4;
        Ok(value)
    }
}

// ---------------------------------------------------------------------------
// Diagnostics: exactly one error, exact code, exact span.
// ---------------------------------------------------------------------------

struct Span {
    file: String,
    start: usize,
    end: usize,
    line_start: usize,
    column_start: usize,
    line_end: usize,
    column_end: usize,
}

struct Diag {
    level: String,
    message: String,
    code: Option<String>,
    spans: Vec<(Span, bool)>,
}

/// Every `$message_type == "diagnostic"` line, parsed. Anything
/// unparsable or misshapen panics: the harness must be red, not
/// blind, when the compiler's output changes shape.
fn diagnostics_of(case: &str, text: &str) -> Vec<Diag> {
    let mut out = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let json = JsonParser::parse(line)
            .unwrap_or_else(|e| panic!("{case}: unparsable rustc line {}: {e}", number + 1));
        if json.get("$message_type").and_then(Json::as_str) != Some("diagnostic") {
            continue;
        }
        let need = |key: &str| -> &Json {
            json.get(key)
                .unwrap_or_else(|| panic!("{case}: diagnostic without {key}: {line}"))
        };
        let spans = need("spans")
            .as_arr()
            .unwrap_or_else(|| panic!("{case}: spans not an array: {line}"));
        let mut parsed = Vec::new();
        for span in spans {
            let field = |key: &str| -> &Json {
                span.get(key)
                    .unwrap_or_else(|| panic!("{case}: span without {key}: {line}"))
            };
            let text_of = |key: &str| -> String {
                field(key)
                    .as_str()
                    .unwrap_or_else(|| panic!("{case}: span {key} not a string: {line}"))
                    .to_string()
            };
            let num_of = |key: &str| -> usize {
                field(key)
                    .as_u64()
                    .unwrap_or_else(|| panic!("{case}: span {key} not a number: {line}"))
                    as usize
            };
            parsed.push((
                Span {
                    file: text_of("file_name"),
                    start: num_of("byte_start"),
                    end: num_of("byte_end"),
                    line_start: num_of("line_start"),
                    column_start: num_of("column_start"),
                    line_end: num_of("line_end"),
                    column_end: num_of("column_end"),
                },
                field("is_primary").as_bool().unwrap_or(false),
            ));
        }
        out.push(Diag {
            level: need("level")
                .as_str()
                .unwrap_or_else(|| panic!("{case}: level not a string: {line}"))
                .to_string(),
            message: need("message")
                .as_str()
                .unwrap_or_else(|| panic!("{case}: message not a string: {line}"))
                .to_string(),
            code: json
                .get("code")
                .and_then(|code| code.get("code"))
                .and_then(Json::as_str)
                .map(str::to_string),
            spans: parsed,
        });
    }
    out
}

/// One line per error for failure messages: code, file, byte span,
/// message head.
fn summarize(errors: &[&Diag]) -> String {
    errors
        .iter()
        .map(|error| {
            let here = error
                .spans
                .first()
                .map(|(span, _)| format!("{}[{}..{}]", span.file, span.start, span.end))
                .unwrap_or_else(|| "<no span>".to_string());
            format!(
                "{} {here}: {}",
                error.code.as_deref().unwrap_or("?"),
                error.message.chars().take(90).collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

/// The pinned expectation for one case: error code plus the primary
/// span's file name, every coordinate, and covered text. Absolute
/// paths are not portable across checkouts, so the file matches by
/// suffix; everything else compares exactly.
struct Expected {
    code: &'static str,
    file: &'static str,
    text: &'static str,
    byte_start: usize,
    byte_end: usize,
    line_start: usize,
    column_start: usize,
    line_end: usize,
    column_end: usize,
}

/// The error itself must match: code, then the primary span's file,
/// every coordinate, then the covered text. Coordinates come before
/// text so a moved expression fails on position even where the text
/// alone would still match.
fn assert_error_matches(case: &str, error: &Diag, expected: &Expected) {
    assert_eq!(
        error.code.as_deref(),
        Some(expected.code),
        "{case}: code is {:?}, want {}",
        error.code,
        expected.code,
    );
    let primary = error
        .spans
        .iter()
        .find(|(_, primary)| *primary)
        .map(|(span, _)| span)
        .unwrap_or_else(|| panic!("{case}: the one error has no primary span"));
    assert!(
        primary.file.ends_with(expected.file),
        "{case}: span file is {}, want suffix {}",
        primary.file,
        expected.file
    );
    assert_eq!(
        primary.start, expected.byte_start,
        "{case}: byte_start is {}, want {}",
        primary.start, expected.byte_start
    );
    assert_eq!(
        primary.end, expected.byte_end,
        "{case}: byte_end is {}, want {}",
        primary.end, expected.byte_end
    );
    assert_eq!(
        primary.line_start, expected.line_start,
        "{case}: line_start is {}, want {}",
        primary.line_start, expected.line_start
    );
    assert_eq!(
        primary.column_start, expected.column_start,
        "{case}: column_start is {}, want {}",
        primary.column_start, expected.column_start
    );
    assert_eq!(
        primary.line_end, expected.line_end,
        "{case}: line_end is {}, want {}",
        primary.line_end, expected.line_end
    );
    assert_eq!(
        primary.column_end, expected.column_end,
        "{case}: column_end is {}, want {}",
        primary.column_end, expected.column_end
    );
    let bytes = std::fs::read(&primary.file)
        .unwrap_or_else(|e| panic!("{case}: cannot read {}: {e}", primary.file));
    let covered = bytes.get(primary.start..primary.end).unwrap_or_else(|| {
        panic!(
            "{case}: span {}..{} out of bounds in {}",
            primary.start, primary.end, primary.file
        )
    });
    assert_eq!(
        covered,
        expected.text.as_bytes(),
        "{case}: span covers {:?}, want {:?}",
        String::from_utf8_lossy(covered),
        expected.text
    );
}

/// The whole proof in one assert: the run failed with exactly one
/// spanned error, and that error matches. The abort trailer's own
/// error count is cross-checked, so even a spanless second error
/// trips the case.
fn assert_single_error(case: &str, output: &Output, expected: &Expected) {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if output.status.success() {
        panic!("{case}: COMPILED (widened visibility or regrown method?)");
    }
    let diags = diagnostics_of(case, &text);
    let errors: Vec<&Diag> = diags.iter().filter(|d| d.level == "error").collect();
    let real: Vec<&Diag> = errors
        .iter()
        .filter(|d| !d.spans.is_empty())
        .copied()
        .collect();
    for trailer in errors.iter().filter(|d| d.spans.is_empty()) {
        assert!(
            trailer.code.is_none(),
            "{case}: spanless error carries a code: {}",
            summarize(&[trailer])
        );
    }
    assert_eq!(
        real.len(),
        1,
        "{case}: expected exactly one error, found {}: {}",
        real.len(),
        summarize(&real)
    );
    let abort_count = errors
        .iter()
        .filter(|d| d.spans.is_empty())
        .filter_map(|d| d.message.strip_prefix("aborting due to "))
        .filter_map(|rest| rest.split_whitespace().next())
        .collect::<Vec<_>>();
    assert_eq!(
        abort_count,
        ["1"],
        "{case}: abort trailer must count exactly one error: {abort_count:?}"
    );
    assert_error_matches(case, real[0], expected);
}

// ---------------------------------------------------------------------------
// Cases.
// ---------------------------------------------------------------------------

/// Compile `src/lib.rs` with one in-crate probe cfg enabled.
fn compile_in_crate(cfg: &str) -> Output {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let scratch = scratch_dir(cfg);
    let args = [
        "--edition=2024".to_string(),
        "--crate-type=lib".to_string(),
        "--emit=metadata".to_string(),
        "--error-format=json".to_string(),
        format!("--cfg={cfg}"),
        root.join("src").join("lib.rs").display().to_string(),
        "-o".to_string(),
        scratch.join("probe.rmeta").display().to_string(),
    ];
    let output = run_rustc(cfg, &args);
    std::fs::remove_dir_all(&scratch).ok();
    output
}

/// A freshly built rlib of this crate, shared by the external cases.
/// Built once per test process; the small dir is deliberately not
/// removed (shared across the parallel cases).
static RLIB: OnceLock<PathBuf> = OnceLock::new();

fn crate_rlib() -> PathBuf {
    RLIB.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let scratch = scratch_dir("rlib-shared");
        let rlib = scratch.join("libscopekit_credit.rlib");
        let args = [
            "--edition=2024".to_string(),
            "--crate-type=rlib".to_string(),
            root.join("src").join("lib.rs").display().to_string(),
            "-o".to_string(),
            rlib.display().to_string(),
        ];
        let output = run_rustc("rlib-build", &args);
        assert!(
            output.status.success(),
            "rlib-build: the crate itself must compile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        rlib
    })
    .clone()
}

/// External-view snippets: the same bypasses the doc-tests
/// illustrate, compiled as a downstream crate would compile them.
const EXTERNAL_TABLE: &str = "use scopekit_credit::Table;\nfn evil<C: Table>(table: &C) {\n    let _ = table.scan_iter();\n}\n";
const EXTERNAL_FIELD: &str = "use scopekit_credit::Metered;\nfn evil(table: &Metered<Vec<u8>>) {\n    let _ = table.inner;\n}\n";
const EXTERNAL_MODULE: &str = "use scopekit_credit::metered::inner;\nfn evil() {}\n";

/// Pinned primary spans, captured from the pinned rustc. Any move of
/// the offending expression (or any edit above it) changes these and
/// goes red; refresh them from a failing run's `is ...` lines.
const EXPECT_FIELD: Expected = Expected {
    code: "E0616",
    file: "probe.rs",
    text: "0",
    byte_start: 741,
    byte_end: 742,
    line_start: 16,
    column_start: 17,
    line_end: 16,
    column_end: 18,
};
const EXPECT_VISITS: Expected = Expected {
    code: "E0603",
    file: "probe.rs",
    text: "Visits",
    byte_start: 936,
    byte_end: 942,
    line_start: 23,
    column_start: 40,
    line_end: 23,
    column_end: 46,
};
const EXPECT_DRIVE: Expected = Expected {
    code: "E0603",
    file: "probe.rs",
    text: "drive",
    byte_start: 1163,
    byte_end: 1168,
    line_start: 31,
    column_start: 19,
    line_end: 31,
    column_end: 24,
};
const EXPECT_TABLE: Expected = Expected {
    code: "E0599",
    file: "probe.rs",
    text: "scan_iter",
    byte_start: 1478,
    byte_end: 1487,
    line_start: 41,
    column_start: 19,
    line_end: 41,
    column_end: 28,
};
const EXPECT_EXTERNAL_TABLE: Expected = Expected {
    code: "E0599",
    file: "external_table.rs",
    text: "scan_iter",
    byte_start: 77,
    byte_end: 86,
    line_start: 3,
    column_start: 19,
    line_end: 3,
    column_end: 28,
};
const EXPECT_EXTERNAL_FIELD: Expected = Expected {
    code: "E0616",
    file: "external_field.rs",
    text: "inner",
    byte_start: 84,
    byte_end: 89,
    line_start: 3,
    column_start: 19,
    line_end: 3,
    column_end: 24,
};
const EXPECT_EXTERNAL_MODULE: Expected = Expected {
    code: "E0603",
    file: "external_module.rs",
    text: "metered",
    byte_start: 21,
    byte_end: 28,
    line_start: 1,
    column_start: 22,
    line_end: 1,
    column_end: 29,
};

/// Compile one external snippet against the fresh rlib. Returns the
/// output plus the scratch dir: the span file must stay readable
/// until the case has asserted, so the caller cleans up.
fn compile_external(case: &str, source: &str) -> (Output, PathBuf) {
    let scratch = scratch_dir(case);
    let file = scratch.join(format!("{case}.rs"));
    std::fs::write(&file, source).expect("snippet written");
    let rlib = crate_rlib();
    let args = [
        "--edition=2024".to_string(),
        "--crate-type=lib".to_string(),
        "--error-format=json".to_string(),
        format!("--extern=scopekit_credit={}", rlib.display()),
        file.display().to_string(),
        "-o".to_string(),
        scratch.join("snippet.rmeta").display().to_string(),
    ];
    (run_rustc(case, &args), scratch)
}

#[test]
fn wall_refuses_the_wrapper_field() {
    let output = compile_in_crate("scopekit_probe_field");
    assert_single_error("scopekit_probe_field", &output, &EXPECT_FIELD);
}

#[test]
fn wall_refuses_the_visit_driver_type() {
    let output = compile_in_crate("scopekit_probe_visits");
    assert_single_error("scopekit_probe_visits", &output, &EXPECT_VISITS);
}

#[test]
fn wall_refuses_the_paid_loop_driver() {
    let output = compile_in_crate("scopekit_probe_drive");
    assert_single_error("scopekit_probe_drive", &output, &EXPECT_DRIVE);
}

#[test]
fn wall_refuses_raw_iteration_through_the_bound() {
    let output = compile_in_crate("scopekit_probe_table");
    assert_single_error("scopekit_probe_table", &output, &EXPECT_TABLE);
}

#[test]
fn external_table_has_no_raw_iteration() {
    let (output, scratch) = compile_external("external_table", EXTERNAL_TABLE);
    assert_single_error("external_table", &output, &EXPECT_EXTERNAL_TABLE);
    std::fs::remove_dir_all(&scratch).ok();
}

#[test]
fn external_crate_cannot_touch_the_field() {
    let (output, scratch) = compile_external("external_field", EXTERNAL_FIELD);
    assert_single_error("external_field", &output, &EXPECT_EXTERNAL_FIELD);
    std::fs::remove_dir_all(&scratch).ok();
}

#[test]
fn external_crate_cannot_name_the_module() {
    let (output, scratch) = compile_external("external_module", EXTERNAL_MODULE);
    assert_single_error("external_module", &output, &EXPECT_EXTERNAL_MODULE);
    std::fs::remove_dir_all(&scratch).ok();
}

// ---------------------------------------------------------------------------
// The parser tests itself: golden lines captured from the pinned rustc.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod json_tests {
    use super::{Json, JsonParser, diagnostics_of};

    /// A real two-span E0603 line: the parser must find the primary span.
    const GOLDEN_ERROR: &str = r#"{"$message_type":"diagnostic","message":"module `metered` is private","code":{"code":"E0603","explanation":"A private item was used outside its scope.\n\nErroneous code example:\n\n```compile_fail,E0603\nmod foo {\n    const PRIVATE: u32 = 0x_a_bad_1dea_u32; // This const is private, so we\n                                            // can't use it outside of the\n                                            // `foo` module.\n}\n\nprintln!(\"const value: {}\", foo::PRIVATE); // error: constant `PRIVATE`\n                                                  //        is private\n```\n\nIn order to fix this error, you need to make the item public by using the `pub`\nkeyword. Example:\n\n```\nmod foo {\n    pub const PRIVATE: u32 = 0x_a_bad_1dea_u32; // We set it public by using the\n                                                // `pub` keyword.\n}\n\nprintln!(\"const value: {}\", foo::PRIVATE); // ok!\n```\n"},"level":"error","spans":[{"file_name":"external_module.rs","byte_start":21,"byte_end":28,"line_start":1,"line_end":1,"column_start":22,"column_end":29,"is_primary":true,"text":[{"text":"use scopekit_credit::metered::inner;","highlight_start":22,"highlight_end":29}],"label":"private module","suggested_replacement":null,"suggestion_applicability":null,"expansion":null},{"file_name":"external_module.rs","byte_start":30,"byte_end":35,"line_start":1,"line_end":1,"column_start":31,"column_end":36,"is_primary":false,"text":[{"text":"use scopekit_credit::metered::inner;","highlight_start":31,"highlight_end":36}],"label":"module `inner` is not publicly re-exported","suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[{"message":"the module `metered` is defined here","code":null,"level":"note","spans":[{"file_name":"/home/user/src/m/p11scope-ws/p11scope/.worktrees/v081-x6-credit-api/crates/shared/scopekit-credit/src/lib.rs","byte_start":1718,"byte_end":1729,"line_start":34,"line_end":34,"column_start":1,"column_end":12,"is_primary":true,"text":[{"text":"mod metered;","highlight_start":1,"highlight_end":12}],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[],"rendered":null}],"rendered":"error[E0603]: module `metered` is private\n  --> external_module.rs:1:22\n   |\n1  | use scopekit_credit::metered::inner;\n   |                      ^^^^^^^  ----- module `inner` is not publicly re-exported\n   |                      |\n   |                      private module\n   |\nnote: the module `metered` is defined here\n  --> /home/user/src/m/p11scope-ws/p11scope/.worktrees/v081-x6-credit-api/crates/shared/scopekit-credit/src/lib.rs:34:1\n   |\n34 | mod metered;\n   | ^^^^^^^^^^^\n\n"}"#;

    const GOLDEN_ABORT: &str = r#"{"$message_type":"diagnostic","message":"aborting due to 1 previous error","code":null,"level":"error","spans":[],"children":[],"rendered":"error: aborting due to 1 previous error\n\n"}"#;

    const GOLDEN_NOTE: &str = r#"{"$message_type":"diagnostic","message":"For more information about this error, try `rustc --explain E0603`.","code":null,"level":"failure-note","spans":[],"children":[],"rendered":"For more information about this error, try `rustc --explain E0603`.\n"}"#;
    #[test]
    fn golden_error_parses_with_its_primary_span() {
        let json = JsonParser::parse(GOLDEN_ERROR).expect("golden parses");
        assert_eq!(
            json.get("$message_type").and_then(Json::as_str),
            Some("diagnostic")
        );
        assert_eq!(json.get("level").and_then(Json::as_str), Some("error"));
        assert_eq!(
            json.get("code")
                .and_then(|code| code.get("code"))
                .and_then(Json::as_str),
            Some("E0603")
        );
        let spans = json.get("spans").and_then(Json::as_arr).expect("spans");
        assert_eq!(spans.len(), 2);
        let primary: Vec<&Json> = spans
            .iter()
            .filter(|s| s.get("is_primary").and_then(Json::as_bool) == Some(true))
            .collect();
        assert_eq!(primary.len(), 1);
        assert_eq!(
            primary[0].get("file_name").and_then(Json::as_str),
            Some("external_module.rs")
        );
        assert_eq!(
            primary[0].get("byte_start").and_then(Json::as_u64),
            Some(21)
        );
        assert_eq!(primary[0].get("byte_end").and_then(Json::as_u64), Some(28));
    }

    #[test]
    fn golden_trailer_and_note_parse() {
        let diags = diagnostics_of("golden", &[GOLDEN_ABORT, GOLDEN_NOTE].join("\n"));
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].level, "error");
        assert!(diags[0].code.is_none());
        assert!(diags[0].spans.is_empty());
        assert_eq!(diags[1].level, "failure-note");
    }

    #[test]
    fn nondiagnostic_lines_are_skipped() {
        let diags = diagnostics_of(
            "golden",
            &format!("{{\"$message_type\":\"artifact\",\"artifact\":\"x\"}}\n{GOLDEN_ABORT}"),
        );
        assert_eq!(diags.len(), 1);
    }

    #[test]
    fn escapes_and_unicode_parse() {
        let json = JsonParser::parse(r#""a\"b\\c/d\neé😀""#).expect("escapes parse");
        assert_eq!(json, Json::Str("a\"b\\c/d\neé😀".to_string()));
        let json = JsonParser::parse(r#""caf\u00e9 \ud83d\ude00""#).expect("surrogates parse");
        assert_eq!(json, Json::Str("café 😀".to_string()));
    }

    #[test]
    fn malformed_lines_fail_closed() {
        for bad in ["{", "[1,}", "\"cut", "{\"a\":01}", "[1.5]", "\"\\x\""] {
            assert!(JsonParser::parse(bad).is_err(), "{bad} must not parse");
        }
        let deep = "[".repeat(100);
        assert!(JsonParser::parse(&deep).is_err());
    }
}

// ---------------------------------------------------------------------------
// Standing negative controls: shifted coordinates must be rejected.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod controls {
    use super::{EXPECT_FIELD, assert_error_matches, diagnostics_of};

    /// A real probe_field error line. If probe.rs moves, the sanity
    /// test below goes red: refresh this line and EXPECT_FIELD together.
    const GOLDEN_FIELD: &str = r#"{"$message_type":"diagnostic","message":"field `0` of struct `Inner` is private","code":{"code":"E0616","explanation":"Attempted to access a private field on a struct.\n\nErroneous code example:\n\n```compile_fail,E0616\nmod some_module {\n    pub struct Foo {\n        x: u32, // So `x` is private in here.\n    }\n\n    impl Foo {\n        pub fn new() -> Foo { Foo { x: 0 } }\n    }\n}\n\nlet f = some_module::Foo::new();\nprintln!(\"{}\", f.x); // error: field `x` of struct `some_module::Foo` is private\n```\n\nIf you want to access this field, you have two options:\n\n1) Set the field public:\n\n```\nmod some_module {\n    pub struct Foo {\n        pub x: u32, // `x` is now public.\n    }\n\n    impl Foo {\n        pub fn new() -> Foo { Foo { x: 0 } }\n    }\n}\n\nlet f = some_module::Foo::new();\nprintln!(\"{}\", f.x); // ok!\n```\n\n2) Add a getter function:\n\n```\nmod some_module {\n    pub struct Foo {\n        x: u32, // So `x` is still private in here.\n    }\n\n    impl Foo {\n        pub fn new() -> Foo { Foo { x: 0 } }\n\n        // We create the getter function here:\n        pub fn get_x(&self) -> &u32 { &self.x }\n    }\n}\n\nlet f = some_module::Foo::new();\nprintln!(\"{}\", f.get_x()); // ok!\n```\n"},"level":"error","spans":[{"file_name":"/home/user/src/m/p11scope-ws/p11scope/.worktrees/v081-x6-credit-api/crates/shared/scopekit-credit/src/metered/probe.rs","byte_start":741,"byte_end":742,"line_start":16,"line_end":16,"column_start":17,"column_end":18,"is_primary":true,"text":[{"text":"    table.inner.0.len()","highlight_start":17,"highlight_end":18}],"label":"private field","suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[],"rendered":"error[E0616]: field `0` of struct `Inner` is private\n  --> /home/user/src/m/p11scope-ws/p11scope/.worktrees/v081-x6-credit-api/crates/shared/scopekit-credit/src/metered/probe.rs:16:17\n   |\n16 |     table.inner.0.len()\n   |                 ^ private field\n\n"}"#;
    /// The golden parsed, with its file rewritten to this checkout's
    /// probe.rs (the captured absolute path is not portable).
    fn golden_diag(line: &str) -> super::Diag {
        let mut diags = diagnostics_of("control", line);
        assert_eq!(diags.len(), 1);
        let mut diag = diags.pop().expect("one diag");
        let here = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("metered")
            .join("probe.rs");
        diag.spans[0].0.file = here.display().to_string();
        diag
    }

    /// Calibration: the unshifted golden matches. A red here means
    /// probe.rs moved and the golden plus EXPECT_FIELD need a joint
    /// refresh — not that the wall broke.
    #[test]
    fn golden_matches_current_expectations() {
        let diag = golden_diag(GOLDEN_FIELD);
        assert_error_matches("control-sanity", &diag, &EXPECT_FIELD);
    }

    /// One byte right: byte coordinates must reject.
    #[test]
    #[should_panic(expected = "byte_start is")]
    fn control_byte_shift_is_rejected() {
        let shifted = GOLDEN_FIELD.replace(
            "\"byte_start\":741,\"byte_end\":742",
            "\"byte_start\":742,\"byte_end\":743",
        );
        assert!(shifted != GOLDEN_FIELD, "shift must apply");
        let diag = golden_diag(&shifted);
        assert_error_matches("control-byte", &diag, &EXPECT_FIELD);
    }

    /// One line down: line coordinates must reject.
    #[test]
    #[should_panic(expected = "line_start is")]
    fn control_line_shift_is_rejected() {
        let shifted = GOLDEN_FIELD.replace(
            "\"line_start\":16,\"line_end\":16",
            "\"line_start\":17,\"line_end\":17",
        );
        assert!(shifted != GOLDEN_FIELD, "shift must apply");
        let diag = golden_diag(&shifted);
        assert_error_matches("control-line", &diag, &EXPECT_FIELD);
    }
}
