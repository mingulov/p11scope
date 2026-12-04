//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed gap, refusal, skip, deferral and coverage kinds.
//!
//! Beside-built owner (v0.7.3 lane `v073-beside-records`, base
//! "810cadbdb"): this module will own every record kind once the wave 4B
//! producer switches land. Until the switch it is declared
//! `#[cfg(test)]` and changes no shipped byte.
//!
//! Old owners, all mirrored live (`MIRRORS.toml`, `CALLERS.md`):
//! `plan` (refusal kinds and classifiers), `discovery::scan` and
//! `render` (skip vocabulary and the capture projection),
//! `discovery::{inventory_coordinator, handle_table, identity}` and
//! `discovery::engine` (deferral vocabulary), `discovery::caller_registry`
//! and `render` (coverage vocabulary and the verdict gate).
//!
//! Same behaviour as the old owners: same bounds, same refusals, same
//! text. Every port is byte-identical; the differential tests call the
//! old items directly. No PKCS#11 name appears here: function-name
//! recognition stays in `kinds` (taken as a verdict input), and the
//! manifest selection types appear only in one coverage fixture.

pub(crate) mod catalogue;
pub(crate) mod coverage;
pub(crate) mod deferral;
pub(crate) mod gap;
pub(crate) mod refusal;
pub(crate) mod skip;

#[cfg(test)]
mod tests {
    use std::process::Command;

    /// The caller inventory is exact: the committed grep script's output
    /// equals the checked-in list byte for byte. Regenerate with
    /// `src/records/callers.sh > src/records/callers.tsv` and review the
    /// diff: a new caller joins the switch list, a lost one is a bug.
    #[test]
    fn caller_inventory_is_exact() {
        let root = env!("CARGO_MANIFEST_DIR");
        let script = format!("{root}/src/records/callers.sh");
        let output = Command::new("bash")
            .arg(&script)
            .current_dir(root)
            .output()
            .expect("run callers.sh");
        assert!(
            output.status.success(),
            "callers.sh failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let got = String::from_utf8(output.stdout).expect("callers.sh output is UTF-8");
        let want =
            std::fs::read_to_string(format!("{root}/src/records/callers.tsv")).expect("read list");
        assert_eq!(got, want, "caller list drifted; regenerate and review");
    }
}
