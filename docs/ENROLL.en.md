# Custodian enrollment (Windows x64) — v0.1.1

**Goal:** Each custodian creates their own encrypted key for the assigned
role (A, B, C or D). The GUI needs no network, Google account, command line,
or backup package for enrollment.

## Prepare

- Obtain the trusted `DoomsdayVault.exe` and its expected SHA-256 from an
  independently trusted channel. In PowerShell, run
  `Get-FileHash -Algorithm SHA256 -LiteralPath .\DoomsdayVault.exe` and
  compare all 64 hex characters. This candidate is not Authenticode-signed;
  if Windows warns, stop and ask your administrator to verify, rather than
  disabling protections.
- Use a trusted computer and an access-controlled, local folder, not a network,
  shared, or automatically cloud-synchronized folder. Avoid remote-control
  sessions that could disclose your password.

## Create a key

1. Open the EXE. Select **Tạo khóa** (Create key) on the recovery screen.
2. Explicitly select your assigned role in the **Chọn vai trò** (Choose role)
   list. There is no default role; creation is blocked until you choose.
   Each custodian creates only their own key. A can recover alone, so do not
   choose A if assigned B, C or D.
3. Enter the new passphrase twice. Use 12–1024 printable ASCII characters
   (U+0020–U+007E), including unaccented letters, digits, ASCII punctuation,
   and spaces. Prefer **at least 24 independently random characters** or
   randomly chosen ASCII words. Never reuse an account password. If warned
   about short/repetitive input, choose a better passphrase. Length alone
   does not establish entropy. Old v0.1.0 Unicode passwords still work when
   unlocking their existing wraps.
4. Select **Chọn tệp…** (Choose file), choose an existing private folder,
   and keep the name `A.wrap.json`, `B.wrap.json`, `C.wrap.json`, or
   `D.wrap.json`, matching your role. An existing file will not be overwritten.
5. Select **Tạo khóa**. Wait for success: the program has saved and reopened
   the file with your password. If it reports an error, do not use or
   distribute the file until checked.
6. Record the displayed public details:
   - Role.
   - Public recipient fingerprint: SHA-256 of the canonical age recipient
     string in UTF-8, without a newline.
   - Wrap SHA-256: a hash of the exact encrypted file bytes.
7. Transfer **only the encrypted wrap** to the authorized backup administrator
   via a private channel. Use an independent authenticated channel, e.g.
   a phone conversation, to compare the role and both hashes. Hashes alone
   do not authenticate a person. Never share your password or publish real
   wraps or metadata to the public repository.
8. Keep your password private and secure, and retain an authorized encrypted
   copy of your wrap separately from the password. A lost password cannot
   be reset to unlock the old wrap. The backup operator should verify the
   entire roster before use. Opening a wrap does not prove package inclusion.

## Optional independent check (no backup required)

Verify the expected hash of `dv-windows-amd64.exe` independently, then open
PowerShell in its folder:

```powershell
.\dv-windows-amd64.exe check-wrap --wrap "C:\Vault\A.wrap.json"
```

Enter your password only at the interactive, no-echo prompt. On success,
compare the role, recipient fingerprint and wrap SHA-256. Legacy Unicode
passwords must be entered exactly as before; no Unicode normalization is
performed.

If you prefer the interactive console to the GUI:

```powershell
.\dv-windows-amd64.exe enroll --role A --out "C:\Vault\A.wrap.json"
```

The Linux executable `dv-linux-amd64` uses the same flags. Do not use command
arguments, environment variables, files, pipes, logs, screenshots or chat for
passwords. Avoid copying passwords to the clipboard.

## Lost or compromised keys

Notify the administrator via a verified private channel. Re-enroll on a
trusted endpoint, verify all four recipients, and test package recovery
before switching the registry. New passwords/identities cannot revoke old
packages. See [SECURITY.md](../SECURITY.md) and [recovery guide](RECOVERY.en.md).
