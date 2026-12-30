# Doomsday Vault v0.1.1

Encrypted backup and offline disaster recovery. A signing-verified package restores with **A (Master) alone**, or **two different people among B, C and D**, on the same machine. No authentication service, database, browser or OTP is used for decryption.

**Status:** synthetic pilot / acceptance candidate. Do not make it your only backup. See [test report](docs/TEST-REPORT.md) for gates and [security model](SECURITY.md) for boundaries.

## Deliverables

- `dv-linux-amd64`: enrollment, package creation, readback verification, and command-line recovery.
- `dv-windows-amd64.exe`: Windows x64 interactive CLI, including `enroll` and `check-wrap`.
- `DoomsdayVault.exe`: Windows x64 portable recovery and personal key enrollment. Copy the verified executable, verified signing public key and package to the clean PC. No installer, rclone or separate age/SOPS binaries needed for recovery.
- [Tạo khóa tiếng Việt](docs/ENROLL.vi.md) · [Enrollment in English](docs/ENROLL.en.md) · [Windows offline drill](docs/WINDOWS-OFFLINE-DRILL.vi.md)
- [Khôi phục tiếng Việt](docs/RECOVERY.vi.md) · [Recovery in English](docs/RECOVERY.en.md)
- [Pilot Drive / rclone](docs/PILOT.md) · [Format](docs/FORMAT.md) · [Tests](docs/TEST-REPORT.md)

## Prepare a package (Linux amd64)

Use four separate trusted endpoints for enrollment. New passwords are printable ASCII, 12–1024 characters; prefer at least 24 randomly generated characters. Legacy wrapped keys still accept their original password bytes. Each person keeps their own high-entropy passphrase; copy only the encrypted wrap to the sender. The signing seed is **not** a decryption credential and must not be in the source snapshot, repo, package, Drive, or shared with recovery users.

```bash
umask 077
mkdir -p registry
# Each command is run by its own custodian. Transfer only the resulting .wrap.json.
dv-linux-amd64 enroll --role A --out registry/A.wrap.json
dv-linux-amd64 enroll --role B --out registry/B.wrap.json
dv-linux-amd64 enroll --role C --out registry/C.wrap.json
dv-linux-amd64 enroll --role D --out registry/D.wrap.json
# First setup only. Store the returned public key off-site, independent of Drive.
dv-linux-amd64 signer-init --out /restricted/vault-signing.seed
dv-linux-amd64 pack --src ./consistent-snapshot --registry ./registry \
  --signer /restricted/vault-signing.seed --out ./vault-package
dv-linux-amd64 verify --package ./vault-package --trust "$TRUSTED_ED25519_HEX"
```

`pack` requires a new output outside the source. Quiesce applications and use a real consistent source snapshot; this program does not snapshot disks, databases or VMs. A failure leaves an incomplete directory, never a valid `COMPLETE`; retry with a new directory. File contents and paths are preserved, not ACLs/owners/permissions/xattrs/sparse layout/timestamps. Symlinks, special files, Windows pathname ambiguities and case collisions are rejected. Plan space for the ciphertext and the separate restored tree; test at actual data size before deployment.

### Verify a personal wrap

Run `dv-linux-amd64 check-wrap --wrap registry/A.wrap.json` or the Windows
console equivalent on a trusted local machine. The command prompts
interactively and displays the role, recipient fingerprint and exact wrap
SHA-256 only after successfully unlocking the file. This is not a package
recovery test. Compare both fingerprints via a separate trusted channel.

### Transport (legacy v0.1.0 pilot only)

**Do not install a Viewer OAuth config on the packaging machine.** The
legacy two-config script below was used for the v0.1.0 pilot and is left
unchanged in v0.1.1. Daily writer-only readback and a periodic Viewer-only
verification from a separate machine are planned for the next phase;
they are not implemented here. Do not describe writer readback as
independent verification.

Provision separate rclone writer and reader OAuth configs and confirm they belong to different Google accounts. Use a **dedicated** test folder with the reader set to explicitly read-only. Keep configs/tokens out of chat, source and shared media. Use the same folder as visible to each account; the writer's scope does not prove the reader's scope.

```bash
DV=./dv-linux-amd64 scripts/publish-rclone.sh ./vault-package "$TRUSTED_ED25519_HEX" \
  /restricted/rclone-writer.conf writer:TestVault \
  /restricted/rclone-reader.conf reader:TestVault
```

Use a single publisher per package ID. The script rejects visible pre-existing content, uploads only the eight signed/hashed files, downloads with the reader's config, verifies the signature and SHA-256, uploads `COMPLETE` last, then reads it back and reverifies. A timeout can leave a remote incomplete package; quarantine it and use a new package ID after assessing whether the final marker landed. The script does not delete existing remote data. rclone local is a transport rehearsal, not proof of separate-account ACLs, Drive behavior, or MFA. Later NAS integration can reuse the readback contract but is not accepted in this release.

### Offline CLI (Linux or Windows)

```bash
dv-linux-amd64 restore --package ./vault-package --trust "$TRUSTED_ED25519_HEX" \
  --roles B,C --out ./new-restore-directory
```

Do not put passwords in arguments, environments or pipes. The CLI prompts on a local TTY. The requested output must not already exist, even if empty.

## Build and test

From the source root, use the pinned Go toolchain in `go.mod`. The first build requires the Go modules (including `go.sum` verification). Artifacts run without those tools installed. Default binaries use CGO disabled and Go AMD64 v1.

```bash
go mod verify
go test ./...
go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./cmd/DoomsdayVault ./vault
scripts/build.sh dist
python3 scripts/smoke-cli.py dist/dv-linux-amd64  # Python 3.11+, Git, rclone
python3 scripts/smoke-enrollment.py dist/dv-linux-amd64  # public synthetic CLI cases
scripts/offline-test.sh                          # Linux unshare + network namespace
DV_SOPS_CLI=/verified/sops go test -count=1 -run TestOfficialSOPSInterop -v ./vault
```

MIT license unchanged from upstream. Redistributed binaries include third-party notices in the distribution. Primary references: [age](https://github.com/FiloSottile/age), [SOPS key groups](https://getsops.io/docs/), [rclone Drive](https://rclone.org/drive/).
