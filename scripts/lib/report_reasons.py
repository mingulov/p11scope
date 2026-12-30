# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""One owner for report skip-reason sentences.

`docs/schema/reasons-v3.json` (generated from `src/report_reasons.rs`)
holds every sentence that can stand in a report's skip rows, with its
canonical name, the subjects it stands under, and the report kinds it
can stand in. Scripts name reasons by name and read the texts here;
no script copies a sentence. A missing or unreadable file is a loud
error at first use, never a silent empty vocabulary.
"""

import json
from pathlib import Path

#: The generated file, resolved from this file's own place so staged
#: trees work: it sits beside `docs/schema/` under the same root that
#: holds `scripts/lib/`.
FILE = Path(__file__).resolve().parents[2] / "docs" / "schema" / "reasons-v3.json"

_cache = None


def load(path=None):
    """The file's entries by canonical name, in canonical order.

    `path` reads another file (tests only); otherwise the result is
    cached per process. A missing, malformed or shapeless file raises
    a loud error naming the file.
    """
    global _cache
    if path is None and _cache is not None:
        return _cache
    file = Path(path) if path is not None else FILE
    try:
        raw = file.read_text(encoding="utf-8")
    except OSError as error:
        raise FileNotFoundError(
            f"report reasons file missing: {file} ({error}); stage "
            "docs/schema/reasons-v3.json beside the script tree "
            "(generated from src/report_reasons.rs; the Rust test "
            "report_reasons::tests::generated_file_matches_the_type "
            "says how to write it again)"
        ) from error
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError(
            f"report reasons file malformed: {file}: {error}"
        ) from error
    try:
        entries = {entry["name"]: entry for entry in document["reasons"]}
    except (KeyError, TypeError) as error:
        raise ValueError(
            f"report reasons file has no reasons list: {file}"
        ) from error
    if path is None:
        _cache = entries
    return entries


def text(name, path=None):
    """The reported sentence for the canonical reason `name`."""
    try:
        return load(path)[name]["text"]
    except KeyError:
        raise KeyError(f"unknown report reason {name!r} (see {FILE})") from None


def subjects(name, path=None):
    """The subjects the canonical reason `name` stands under."""
    try:
        return list(load(path)[name]["subjects"])
    except KeyError:
        raise KeyError(f"unknown report reason {name!r} (see {FILE})") from None


def reports(name, path=None):
    """The report kinds the canonical reason `name` can stand in."""
    try:
        return list(load(path)[name]["reports"])
    except KeyError:
        raise KeyError(f"unknown report reason {name!r} (see {FILE})") from None


def names(path=None):
    """Every canonical reason name, in canonical order."""
    return list(load(path))


def valid_for(kind, path=None):
    """The canonical names that can stand in the report kind `kind`."""
    return {name for name, entry in load(path).items() if kind in entry["reports"]}
