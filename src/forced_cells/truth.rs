//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What was really called, from plain kernel trace probes that p11scope has
//! no part in (`scripts/record-truth.py`). Nothing here knows what the
//! probed files are.

use std::path::{Path, PathBuf};
use std::process::Command;

/// One call from outside into a probed file.
#[derive(Debug, Clone)]
pub(super) struct Call {
    pub(super) ns: u64,
    pub(super) pid: u32,
    pub(super) file: PathBuf,
}

/// A running count. The probes go when the test process does.
pub(super) struct Counter {
    run: String,
}

fn script(arguments: &[&std::ffi::OsStr]) -> String {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/record-truth.py");
    let done = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .args(arguments)
        .output()
        .expect("run record-truth.py");
    let log = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "the truth count failed: {log}");
    eprint!("{log}");
    String::from_utf8_lossy(&done.stdout).trim().to_string()
}

impl Counter {
    pub(super) fn start(files: &[&Path]) -> Self {
        let owner = std::process::id().to_string();
        let mut arguments: Vec<&std::ffi::OsStr> =
            vec!["start".as_ref(), "--owner".as_ref(), owner.as_ref()];
        arguments.extend(files.iter().map(|file| file.as_os_str()));
        Self {
            run: script(&arguments),
        }
    }

    pub(super) fn stop(self, into: &Path) -> Vec<Call> {
        let output = into.join("truth.txt");
        script(&[
            "stop".as_ref(),
            self.run.as_ref(),
            "-o".as_ref(),
            output.as_os_str(),
        ]);
        let text = std::fs::read_to_string(&output).expect("read the truth");
        // "<ns> <pid> <file> <offset> <depth>"; the other lines start with a word.
        text.lines()
            .filter_map(|line| {
                let mut field = line.split(' ');
                let ns = field.next()?.parse().ok()?;
                let pid = field.next()?.parse().ok()?;
                let file = PathBuf::from(field.next()?);
                let (_offset, depth) = (field.next()?, field.next()?);
                (depth == "0").then_some(Call { ns, pid, file })
            })
            .collect()
    }
}
