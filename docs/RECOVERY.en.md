# Offline recovery on a clean Windows PC

This runbook works without the Linux sender, internal network or company services. **Use only synthetic data until the Windows and Drive acceptance gates in the report are closed.**

## Store independently before a disaster

- Save `DoomsdayVault.exe`, its expected SHA-256 delivered through a trusted channel separate from the backup folder, this runbook, and the package-signing public key (64 hex characters). Do not trust a public key downloaded alongside an untrusted package. Store copies off-site.
- Maintain an independent inventory of approved backup IDs, dates and storage locations. Assign A/B/C/D separate long, random passwords, held by the respective people. Do not record passwords in Drive, the inventory, screenshots or chat. Make a recovery plan for the Drive account and its MFA.

## Recover

1. Retrieve the full package folder with an authorized Google account; use Google Authenticator when prompted at sign-in. The folder contains the manifest, signature, four wrapped identities, SOPS escrow, encrypted payload, and `COMPLETE`. If Drive generated a download ZIP, extract that outer ZIP only.
2. Transfer the package, portable executable and independently trusted public key to a clean Windows x64 machine. Use a private, protected local NTFS directory and short paths such as `D:\Vault\pkg`. Set aside space for the ciphertext and the full restored data. The destination can be `D:\Vault\restored` only if it does not exist yet and `D:\Vault` already exists.
3. Run `Get-FileHash -Algorithm SHA256 -LiteralPath 'D:\Vault\DoomsdayVault.exe'` in PowerShell. Match all 64 hex characters against the value from your separate trust channel. Stop if the value is missing or different. The binary is not Authenticode-signed.
4. For an offline drill, disconnect Wi-Fi and Ethernet before launching the app. For a separate remote session, both custodians can use the same trusted recovery PC via UltraViewer. Confirm the operator and PC, enter each passphrase directly in turn, and avoid chat and clipboard transfers. Anyone controlling the PC could capture input. End the remote session after entry. Record remote and offline drills separately.
5. Open the executable. Paste the local package directory and trusted public key; select **Xác minh** (Verify). Wait for signature, completion and all file hashes to pass. Cross-check package ID/date with the independent inventory. Linux `dv verify` can display the package ID separately if needed.
6. Choose **A**, enter A's password, then press **Mở khóa** (Unlock). Alternatively, one of **B/C/D** enters a password and a different custodian then selects a different role and enters their own password on the same machine.
7. Enter a new destination and select **Khôi phục** (Restore). Wait for success. Compare restored file SHA-256 against an independent reference and run application-specific integrity checks (e.g., `git fsck --full` later on a machine with Git).
8. On failure or cancellation, do not use the incomplete result and do not fabricate a completion marker. A forced shutdown may leave plaintext in a sibling directory named `.dv-restore-*`; isolate it or clean it up once the recovery process is gone. Use a fresh destination for another try.

If A is unavailable, you need two of B/C/D. If neither route is available, use an independently maintained backup; there is no override. See [SECURITY.md](../SECURITY.md) for rotation and incidents.

## Windows acceptance evidence

On a clean Windows x64 machine, record the OS version, EXE hash, package IDs and network isolation. Exercise A, BC/CB, BD/DB, CD/DC; compare every restored file's SHA-256. Exercise failed single-role attempts, a repeated role, wrong passwords, damaged/swapped/missing packages, and an already existing destination. Cancel a large restore mid-run and retry. Do not record passwords, tokens or screens where passwords are entered.
