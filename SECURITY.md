# Security policy and threat model

## Who can recover

A owns an age X25519 identity that can directly open any package addressed to A. B, C and D each own a distinct age X25519 identity. Each backup creates a temporary age identity T, used as the second recipient. T is escrowed in an authenticated SOPS JSON document with three independent age groups and Shamir threshold 2. Each package includes four Argon2id/AES-256-GCM identity envelopes, but not the four plaintext identities or passwords. The sender stores the envelopes/public recipients and the signing seed, not the custodian passwords or decryption keys. T and symmetric keys exist transiently in memory. Go cannot guarantee all copies are scrubbed; memory scraping, swap, hibernation, crash dumps and open recovery sessions remain risks.

Bring the expected Ed25519 public key **from a separate trust channel**, not from the Drive package. It verifies the exact manifest bytes; the manifest authenticates file names, lengths, and SHA-256. `COMPLETE` binds to that manifest but is a publish marker, not proof of freshness or disaster readiness. Verify the intended package ID/date against a separately retained backup inventory. A stolen signing seed can produce authentic-looking new packages but does not automatically decrypt old ones.

## Operational limits

- Off-site package copies permit offline password guessing. Use separate, long, high-entropy passphrases (e.g. at least six words selected by a strong random generator); never reuse account passwords. For new enrollment, use 12–1024 printable ASCII characters; 24 or more independently random characters are recommended. Existing Unicode passwords are accepted exactly as originally entered. The short/repetition warning is not an entropy check. Enrollment requires an explicit role choice; A is never preselected in the GUI. Custodians must verify each other's role/recipient fingerprints against an independently stored roster. Software enforces different keys/roles, not physical identities or non-collusion. A standalone wrap check verifies the AEAD and decrypted recipient, not its inclusion in a particular package, the sender’s identity, or who holds the password. Exchange the role, SHA-256 of canonical age recipient text (no newline), and SHA-256 of exact wrap bytes through separate authenticated channels. Store the wrap in a local access-controlled directory; avoid shared or automatically synchronized folders.
- Both custodians enter their passphrases on the same trusted PC. Prefer local entry. Remote assistance (e.g. UltraViewer) requires trust in the endpoint, its operator and the session. They could capture both passphrases or see plaintext. A remote session does not qualify as an offline drill. Drive MFA applies at sign-in. A stored OAuth token can retain access without another interactive challenge.
- A compromised sender can read source snapshots, alter future backups, steal the signing seed, or omit/change recipients before packaging. Protect the sender and enroll on trusted endpoints. Keep immutable/offline copies and out-of-band inventory. One Drive account or NAS alone is not sufficient.
- This is file backup, not bare-metal recovery. Extract into an access-controlled local NTFS volume on Windows or a local Linux filesystem that supports atomic no-clobber rename. No overwrite, links, device files, alternate data streams, or paths escaping the restore root. v1 limits are 1 TiB total expanded bytes and 1 million entries; individual path limits are more conservative than the tar format. Both compressed and restored size still matter.
- Incomplete output is staged in a hidden-name sibling `.dv-restore-*`; normal failures remove it. Forced shutdown can leave it behind with plaintext. Delete it under an approved local procedure after confirming the restore process is dead. On Windows the staging directory inherits the parent's ACL: do not use a shared/writable-by-others parent. Filesystem fsync/write-through reduce risk but do not replace integrity checks after hard power loss.
- Check backup and restore against recorded hashes and test on clean systems; do not execute files from an untrusted backup. The initial portable binary is not Authenticode-signed. A release hash received independently protects against file substitution, not a compromised build signer, OS or build chain.

## Changes and incidents

Re-enroll affected roles with fresh passphrases on trusted systems; cross-check the complete recipient roster. Produce and test a fresh package with both A and a B/C/D pair before retirement. Old immutable packages retain the prior keys and passwords. Password changes cannot revoke access to old copies; re-package from trusted plaintext or restore/re-encrypt under incident handling. Losing A and any two of B/C/D makes recovery impossible unless another trusted backup exists.

If the signing seed is suspected exposed, freeze publishing and retain old key fingerprints and trusted past inventory offline. Establish a new signing root out of band, reissue validated data into fresh packages, and move to the new pin only after clean recovery testing. Do not accept a replacement public key bundled in an unsigned/untrusted package. If a Drive OAuth credential is exposed, revoke and issue a new narrowly-scoped credential at the provider, then reverify readback and offline recovery.

Report issues privately to the repo owner through an already verified channel. Do not include real credentials, private identities, token files, cleartext, or real packages in an issue. Do not put them in chat.

## Public repository hygiene

Use an assigned GitHub noreply address for author and committer metadata.
Enable private email addresses and blocking of command-line pushes exposing
private email in GitHub account settings. Verify both email fields before
pushing, including API-created commits. Do not put backup-account addresses,
identities or other operational identifiers in public commits. Changing email
settings does not remove existing commit metadata; preserve published release
tags and do not rewrite history without explicit owner approval.
