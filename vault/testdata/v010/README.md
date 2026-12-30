# Public synthetic compatibility fixture — never use for real backups

This directory is intentionally public test data, generated once by the
released Linux amd64 binary from tag v0.1.0, not by the current code.
Release: https://github.com/huydat96/doomsday-vault/releases/tag/v0.1.0
Base commit: e368f9f7f9168d0e17aa1aff3ede9c3e5e0e6c45
Verified release binary SHA-256:
`35d836fafa6a2b0aaa1ceae57a99b4e53377d58a87db2f317729804e7df203e5`

Package ID: `a7bf8248f87fec3b62b1992f01938abc`.
All four wraps were created by that binary's interactive TTY enrollment.
The package was packed and verified by the same binary; the standalone
enrollment bytes match the four wrapped keys included in the package.
The signing seed was generated only for this fixture and discarded.
`pin.txt` contains only its public verification key.

The passwords are intentionally public, not secrets; do not reuse:
- A: `Public synthetic fixture • role A only 2026`
- B: `Public synthetic fixture • role B only 2026`
- C: `Public synthetic fixture • role C only 2026`
- D: `Public synthetic fixture • role D only 2026`

The bullet character is U+2022 (UTF-8 E2 80 A2). These legacy passwords
must remain usable after new-key enrollment becomes ASCII-only.
The fixture contains an invented UTF-8 path and a 1024-byte control file.
Before adoption the released binary restored A, BC, CB, BD, DB, CD, DC;
the restored file hashes matched the expected tree. No real data or
credentials are included. Keep the fixture byte-for-byte; do not regenerate
it with a newer binary. SHA256SUMS describes the fixture data (not this README).
