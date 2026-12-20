# Clipboard Manager Security Design

## Status

Design specification only. Clipboard history, clipboard monitoring, automatic clearing, and clipboard settings are not implemented yet. Do not expose a working clipboard-history control until the Rust backend and UI are connected and tested.

## Goals

- Provide an explicit, user-controlled way to copy vault values and review recent copies.
- Keep clipboard history encrypted at rest with the existing random vault key and XChaCha20-Poly1305.
- Keep secret values out of React state longer than necessary, logs, telemetry, crash reports, URLs, and ordinary command responses.
- Make clipboard retention understandable and configurable.
- Avoid destroying clipboard content that another application or the user has replaced.

## Data handling

- Clipboard history records must be encrypted before SQLite persistence. Store only an opaque identifier, creation time, nonce, and ciphertext outside the encrypted payload.
- Bind ciphertext to its record identifier and a versioned purpose string using AEAD associated data.
- Return metadata-only history listings. Decrypt a selected entry only for an explicit copy action.
- Never persist clipboard plaintext in browser storage, local storage, session storage, logs, or temporary files.
- Use fresh cryptographically secure nonces for every encrypted entry.
- Apply a bounded history size and a retention limit. Pruning must remove old encrypted rows transactionally.
- Clearing history must remove rows and request SQLite secure deletion. This is best-effort storage hygiene, not a guarantee against snapshots, backups, filesystem journaling, or SSD remapping.

## OS clipboard behavior

- Copying to the operating-system clipboard necessarily exposes that value to other applications permitted to read the clipboard. The UI must explain this.
- Automatic clearing must be conditional: clear only if the clipboard still contains the exact value MasterKey copied. Never overwrite or clear a newer clipboard value.
- Auto-clear is best-effort. The app may be closed, suspended, or unable to access the clipboard before the timer expires.
- Do not claim clipboard contents are protected from screenshots, clipboard managers, malware, remote desktop software, or other processes with clipboard access.
- Do not silently monitor all clipboard activity in the first implementation. Start with explicit copies initiated inside MasterKey.
- Do not automatically capture arbitrary clipboard text. That can collect unrelated private information.

## User controls

- Enable/disable encrypted history.
- Configure retention and maximum entry count within safe bounds.
- Clear history immediately.
- Choose an auto-clear interval, including an explicit disabled option.
- Show a visible notice when copying a secret and explain the OS clipboard exposure.
- Provide a clear copy action for an individual history entry.

## Required tests

- Database inspection confirms plaintext values and labels are absent.
- Tampered ciphertext and incorrect keys are rejected.
- Every entry uses a fresh nonce.
- History pruning respects the configured bound.
- Retention removes only expired records.
- Metadata listing never returns plaintext.
- Locking the vault prevents history decryption and copy operations.
- Auto-clear does not clear clipboard content that has changed since MasterKey copied.
- Clipboard access failures are surfaced without claiming a copy or clear succeeded.

## Implementation order

1. Encrypted storage and metadata-only listing in Rust.
2. Explicit copy and history restore-to-clipboard commands.
3. Conditional auto-clear and retention/pruning.
4. Accessible UI and settings, with visible clipboard exposure warnings.
5. Cross-platform tests on Windows and Linux; Android requires a separate platform-specific clipboard lifecycle.
