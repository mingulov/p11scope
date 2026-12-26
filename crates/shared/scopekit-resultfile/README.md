<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# scopekit-resultfile

Writing a result file so that a reader never sees half a file, nobody else can
read or replace it on the way, and a failure leaves the old file.

- `AtomicFile`: a private temporary file beside the target, published by rename.
- `PrivateStream` and `with_trace_file_sink`: a file written line by line.
- Recovery: a result that cannot be saved where asked goes to a per-user folder
  under `/var/tmp`, then `$TMPDIR`, then `/tmp`.
- Handover: root gives the file to the user who asked (`sudo`, or a named owner).

The crate knows files, folders, users and bytes. The names on disk and the words
said to the user that belong to a program come from its `Names` implementation.
The `test-hook` feature holds fault seams for tests; never enable it in a
shipped build.
