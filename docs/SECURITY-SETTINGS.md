# Security Settings and Authentication Design

## Status

Design specification only. The current vault engine does not yet implement PIN unlock, biometric unlock, recovery keys, TOTP, security-key login, configurable lock policies, or full logout semantics. Do not expose these as functional settings until the Rust backend and platform integration are implemented and tested.

## Authentication state machine

The application must distinguish these states:

- **Locked:** vault key is not available to the application session.
- **Unlocked:** vault key is held by the Rust session and vault operations are permitted.
- **Reauthentication required:** the vault remains unlocked, but a sensitive operation requires fresh proof.
- **Logged out:** local convenience-unlock material is removed; the next unlock requires the full master password.
- **Recovery:** a separately authorized recovery flow, never a password-reset shortcut.

Locking and logging out are not synonyms. Locking may preserve an explicitly configured local convenience-unlock wrapper. Logging out must discard that wrapper and any cached authorization state.

## Master password

- Master password is the root authentication secret for the current vault design.
- Derive a wrapping key with Argon2id using a unique random salt and versioned parameters.
- The derived wrapping key protects a randomly generated vault data-encryption key.
- Never use the master password directly as an encryption key.
- Never send the master password to a network service.
- Avoid logging, telemetry, analytics, crash-report capture, or persistent frontend storage of passwords.
- Password changes must re-wrap the existing vault key after successful authentication; they must not re-encrypt every record unless a reviewed migration requires it.

KDF parameters must be benchmarked on supported devices and versioned. Parameter changes must preserve the ability to unlock older vault formats.

## Authentication retry throttling

Master-password unlock and sensitive-action reauthentication share a bounded, in-process retry delay. After the first failed attempt, subsequent failures introduce increasing waits up to a 30-second cap. A successful authentication resets the counter. The delay is non-destructive: it never deletes the vault or permanently locks the user out.

This is a defense against repeated mistakes and casual rapid guessing within one running application process. It is **not** an offline-attack defense, and the in-memory counter resets when the application exits. The vault's password-based key derivation and device security remain essential. A future persistent policy must be designed so that it cannot corrupt or destroy user data.

## PIN convenience unlock

PIN is a local convenience factor, not a replacement for the master password.

- PIN setup is available only after full master-password authentication.
- A PIN-derived key must not directly decrypt the vault database.
- Store only a verifier and/or a key-encryption wrapper protected by platform secure storage. The exact design requires cryptographic review.
- Prefer OS-protected key storage (Windows DPAPI/Credential Manager, Linux Secret Service/KWallet where available, Android Keystore).
- Apply throttling and bounded retry behavior. Do not implement destructive lockout that can destroy user data.
- Clear PIN input and temporary buffers after use.
- Full logout removes the PIN unlock wrapper. The user must authenticate with the master password before setting PIN unlock up again.
- Explain that a short PIN has lower entropy and depends on local device protections and retry limits.

## Biometric convenience unlock

- Use native platform authentication APIs. Never collect, process, or store face or fingerprint templates.
- Biometrics authorize access to a device-protected key; they do not derive the vault encryption key.
- Require master-password authentication to enable biometrics.
- Support OS fallback behavior only where the platform's secure API permits it.
- Revoking biometrics, changing platform enrollment, device compromise, or key invalidation must fail closed and fall back to master-password unlock.
- Full logout removes biometric convenience-unlock authorization.
- Unsupported platforms must show an explanatory unavailable state, not a fake toggle.

## Frontend session cleanup on lock

Both manual and inactivity-triggered vault locks must clear decrypted and transient frontend state after the Rust session confirms the vault key has been dropped. This includes selected record details, unsaved item form values, revealed-field flags, reauthentication input, TOTP display state, history panels, password-health/breach report state, and authentication/settings form values. The encrypted database remains untouched.

The UI must not clear its unlocked state before the Rust lock command succeeds. If the backend lock fails, surface an error and do not pretend the vault is locked.

## Lock, timeout, and logout

User-configurable policies may include:
- Lock after inactivity.
- Lock on application close or minimize.
- Lock when the device locks or sleeps, where supported.
- Lock after a selected interval.
- Clear clipboard after a selected interval.
- Require master-password reauthentication for selected sensitive actions.
- Automatically log out after a separately configured interval.

On lock:
- Drop the Rust unlocked-session key.
- Clear frontend state containing decrypted records.
- Cancel pending sensitive operations.
- Clear transient reveal states.
- Apply clipboard clearing only according to the user's configured policy.

On full logout:
- Perform all lock actions.
- Delete local PIN/biometric key wrappers and cached unlock authorization.
- Remove decrypted caches and local session state.
- Require the full master password on the next unlock.
- Do not delete the encrypted vault database unless the user separately requests vault deletion.

## Recovery key

Recovery is not a password reset. A recovery key must be generated only after full authentication and must be shown once with clear instructions to store it offline.

The design must specify:
- Entropy and encoding.
- How the recovery secret unwraps or re-wraps the vault data-encryption key.
- A separate recovery-key verifier and versioned metadata.
- Confirmation that the user has safely stored the key before enabling recovery.
- Recovery-key rotation and revocation.
- Backup and restore interactions.
- Explicit limitations: if the master password and all recovery material are lost, encrypted data may be unrecoverable.

The recovery mechanism must be independently reviewed before production. Never create a hidden escrow key or a vendor-held universal recovery key.

## Other security settings

Planned settings include TOTP, passkeys/security keys, emergency access, password generator defaults, clipboard exclusions and retention, browser autofill confirmation, session/device management, security reports, encrypted backups, export confirmation, and privacy/diagnostic preferences.

Each setting must define:
1. User-facing purpose and consequences.
2. Persisted configuration schema and migration.
3. Rust-side enforcement.
4. Platform capability requirements.
5. Failure and recovery behavior.
6. Automated tests.

## Required tests

- Master password unlock and wrong-password rejection.
- PIN setup requires full authentication.
- PIN retry throttling and non-destructive recovery.
- Biometric success, cancellation, unavailable API, and invalidated key paths.
- Lock clears active key and decrypted frontend state.
- Logout removes convenience unlock and requires master password.
- Recovery succeeds with valid recovery material and fails safely with invalid material.
- Timeout behavior is deterministic under mocked clocks.
- No secret values or authentication material appear in logs or test snapshots.
