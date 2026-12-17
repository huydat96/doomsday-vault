# Package contract: doomsday-vault/1

A package is a directory. Required exact names:

| Object | Value |
|---|---|
| manifest.json | UTF-8 JSON, `format`, 128-bit random hex package `id`, `created_utc` (RFC3339), map `files` of exact expected names, byte lengths, lowercase SHA-256 |
| manifest.ed25519 | 64-byte raw Ed25519 signature of exact manifest bytes, no canonicalization |
| COMPLETE | Exact lowercase SHA-256 of manifest bytes + LF; written last after local signed readback |
| payload.tar.gz.age | Standard age binary stream to X25519 A or a fresh X25519 recipient T; cleartext single gzip member containing a tar stream |
| recovery.sops.json | Upstream SOPS JSON; one secret string `identity` for T; three 1-key age groups in B, C, D order, threshold 2, upstream MAC checked |
| A.wrap.json, B.wrap.json, C.wrap.json, D.wrap.json | An independent wrapped age identity for each role |

Each `DV-WRAP-v1` envelope uses Argon2id (version 0x13, 3 passes, 65536 KiB, 2 lanes, 32-byte output, independent 16-byte random salt), AES-256-GCM (random 12-byte nonce, full-length tag). AEAD AAD is UTF-8 `Version || NUL || Role || NUL || Recipient`. Byte arrays in JSON use standard base64. Password bytes are used exactly, without Unicode normalization. All four recipients must be distinct. In-memory SOPS decryption allows only explicitly unlocked age identities and no fallback to ambient env/config, cloud KMS or a network key service.

Recovery checks the independent signing pin before accepting passwords. It requires a valid marker and a fresh output name, verifies ciphertext while consuming the age stream, checks age integrity, gzip EOF/footer and tar constraints, then promotes the verified sibling directory without replacement. Publish readback explicitly omits the marker until the remote bytes have been verified; readback sessions cannot unlock.
