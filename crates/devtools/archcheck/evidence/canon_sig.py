#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Prove old-vs-new api signatures token-identical modulo rendering.

Old rendering: proc_macro2 Display (group interiors hug, doc comments
expanded to #[doc = "..."] attributes).
New rendering: uniform single-space token join, outer doc comments kept
verbatim.

Proof per same-source item: walk the new signature left to right,
pairing each doc form (`///` comment, `/** */` comment, explicit
`#[doc]`) positionally with the next old-side `#[doc]` content;
anything unpaired or unequal is reported. The doc-free remainders
must tokenize identically (punctuation split, strings whole).
"""
import json
import re
import sys


def tokenize(s):
    toks = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c.isspace():
            i += 1
            continue
        if c == '"':
            j = i + 1
            while j < n:
                if s[j] == '\\':
                    j += 2
                    continue
                if s[j] == '"':
                    j += 1
                    break
                j += 1
            toks.append(s[i:j])
            i = j
            continue
        if c in '()[]{}<>,;:!.=&|+-*/%#@^~?$':
            for op in ('::', '->', '=>', '==', '!=', '<=', '>=', '&&', '||',
                       '<<', '>>', '...', '..='):
                if s.startswith(op, i):
                    toks.append(op)
                    i += len(op)
                    break
            else:
                toks.append(c)
                i += 1
            continue
        if c == "'":
            j = i + 1
            if j < n and s[j] == '\\':
                j += 2
            while j < n and (s[j].isalnum() or s[j] == '_'):
                j += 1
            if j < n and s[j] == "'" and j > i + 1:
                j += 1
            toks.append(s[i:j])
            i = j
            continue
        m = re.match(r'[A-Za-z0-9_]+', s[i:])
        if m:
            toks.append(m.group(0))
            i += len(m.group(0))
            continue
        toks.append(c)
        i += 1
    return toks


def rust_unescape(s):
    out = []
    i = 0
    while i < len(s):
        if s[i] == '\\' and i + 1 < len(s):
            nxt = s[i + 1]
            out.append({'n': '\n', 't': '\t', 'r': '\r', '\\': '\\', '"': '"',
                        '0': '\0'}.get(nxt, nxt))
            i += 2
        else:
            out.append(s[i])
            i += 1
    return ''.join(out)


def strip_old_docs(toks):
    """Contents of `#[doc = "..."]` runs plus the remaining tokens."""
    contents, rest = [], []
    i = 0
    while i < len(toks):
        if (i + 5 < len(toks) and toks[i] == '#' and toks[i + 1] == '['
                and toks[i + 2] == 'doc' and toks[i + 3] == '='
                and toks[i + 4].startswith('"') and toks[i + 5] == ']'):
            contents.append(rust_unescape(toks[i + 4][1:-1]))
            i += 6
        else:
            rest.append(toks[i])
            i += 1
    return contents, rest


def norm_ws_in_strings(toks):
    """Collapse whitespace runs inside string tokens: the old
    renderer joins all tokens with single spaces (newlines inside
    strings become spaces), the new one keeps string interiors
    verbatim. Same source, so whitespace-only string differences
    are rendering artifacts by construction."""
    return [re.sub(r'\s+', ' ', t) if t.startswith('"') else t for t in toks]


def check_item(old_sig, new_sig):
    """Returns None when equivalent, else a reason string."""
    old_contents, old_rest = strip_old_docs(tokenize(old_sig))
    old_rest = norm_ws_in_strings(old_rest)
    # Walk the new signature, pairing each doc form with the next old
    # content; accumulate the doc-free remainder.
    n = len(new_sig)
    pos, exp_idx = 0, 0
    out = []
    while pos < n:
        c = new_sig[pos]
        if c.isspace():
            out.append(c)
            pos += 1
            continue
        if c == '"':
            j = pos + 1
            while j < n:
                if new_sig[j] == '\\':
                    j += 2
                    continue
                if new_sig[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(new_sig[pos:j])
            pos = j
            continue
        if new_sig.startswith('/**', pos) and not new_sig.startswith('/***', pos):
            end = new_sig.find('*/', pos)
            if end < 0:
                return 'unterminated-block-doc'
            content = new_sig[pos + 3:end]
            if exp_idx >= len(old_contents) or old_contents[exp_idx] != content:
                return 'block-doc-mismatch'
            exp_idx += 1
            pos = end + 2
            continue
        if new_sig.startswith('/*', pos):
            end = new_sig.find('*/', pos)
            pos = n if end < 0 else end + 2
            continue
        if new_sig.startswith('///', pos) and not new_sig.startswith('////', pos):
            if exp_idx >= len(old_contents):
                return 'extra-new-doc'
            want = old_contents[exp_idx]
            if want == '':
                # Bare `///`: the marker is immediately followed by
                # the join separator (or the end).
                if pos + 3 < n and not new_sig[pos + 3].isspace():
                    return 'line-doc-mismatch'
                exp_idx += 1
                pos += 3
                continue
            # syn collapses the leading space-run after /// to one
            # space (tabs kept); the new side keeps it verbatim.
            rest = new_sig[pos + 3:]
            new_sp = len(rest) - len(rest.lstrip(' '))
            want_sp = 1 if want.startswith(' ') else 0
            if (new_sp > 0) != (want_sp > 0):
                return 'line-doc-mismatch'
            want_body = want.lstrip(' ')
            if not rest.lstrip(' ').startswith(want_body):
                return 'line-doc-mismatch'
            exp_idx += 1
            pos += 3 + new_sp + len(want_body)
            continue
        if new_sig.startswith('//', pos):
            end = new_sig.find('\n', pos)
            pos = n if end < 0 else end
            continue
        if new_sig.startswith('# [ doc = "', pos):
            j = pos + len('# [ doc = "')
            buf = []
            closed = False
            while j < n:
                if new_sig[j] == '\\' and j + 1 < n:
                    buf.append(new_sig[j:j + 2])
                    j += 2
                    continue
                if new_sig[j] == '"':
                    j += 1
                    closed = True
                    break
                buf.append(new_sig[j])
                j += 1
            if not closed or not new_sig.startswith(' ]', j):
                return 'explicit-doc-shape'
            content = rust_unescape(''.join(buf))
            if exp_idx >= len(old_contents) or old_contents[exp_idx] != content:
                return 'explicit-doc-mismatch'
            exp_idx += 1
            pos = j + 2
            continue
        out.append(c)
        pos += 1
    if exp_idx != len(old_contents):
        return 'old-doc-missing'
    new_toks = norm_ws_in_strings(tokenize(''.join(out)))
    # RA lexes `::` as two colons; syn glues them.
    normed = []
    i = 0
    while i < len(new_toks):
        if (new_toks[i] == ':' and i + 1 < len(new_toks)
                and new_toks[i + 1] == ':'):
            normed.append('::')
            i += 2
        else:
            normed.append(new_toks[i])
            i += 1
    if normed != old_rest:
        return 'tokens'
    return None


def main():
    old = {(i['path'], i['kind']): i for i in json.load(open(sys.argv[1]))['items']}
    new = {(i['path'], i['kind']): i for i in json.load(open(sys.argv[2]))['items']}
    common = sorted(set(old) & set(new))
    samesrc = [k for k in common
               if old[k]['file'] == new[k]['file'] and old[k]['line'] == new[k]['line']]
    bad = []
    for k in samesrc:
        if old[k]['signature'] == new[k]['signature']:
            continue
        reason = check_item(old[k]['signature'], new[k]['signature'])
        if reason is not None:
            bad.append((k, reason))
    print(f"same-source: {len(samesrc)}, mismatches: {len(bad)}")
    for k, why in bad[:25]:
        print("==", k, why)
        print("  old:", old[k]['signature'][:200])
        print("  new:", new[k]['signature'][:200])
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
