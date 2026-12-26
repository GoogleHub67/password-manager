# Architecture

## Current status

The first local vault-engine milestone is implemented on the development branch. The implementation is not yet production-ready or independently audited. See [SECURITY-ENGINE.md](SECURITY-ENGINE.md).

## Components

| Component | Responsibility | Constraint |
| --- | --- | --- |
| Tauri 2 | Desktop shell and IPC boundary | Expose only narrow typed commands |
| Rust | Key derivation, authenticated encryption, vault operations, SQLite access | Security-critical code stays small, tested, and reviewable |
| TypeScript + React | Desktop interface and browser extension | Frontend state is not a security boundary |
| SQLite | Local record persistence | Secret fields are encrypted by the Rust core; database file itself is not SQLCipher-encrypted |
| Python | Optional auxiliary services | Not required for app startup |
| Scala | Optional on-demand classification | Not a persistent background JVM |

## Data flow

The UI invokes a narrow Tauri command layer. Rust owns key derivation, encryption/decryption, session key handling, record validation, and database operations. The unlocked vault key remains in the Rust process session and is not returned to the frontend.

Decrypted record objects are returned to the UI only while the vault is unlocked. The frontend must not log, cache in browser storage, or persist those values independently.

Python and Scala are optional and must not become alternate sources of truth.

## Storage boundary

The current SQLite schema stores vault metadata plus encrypted record envelopes. Record titles, usernames, passwords, websites, and categories are serialized inside authenticated ciphertext. The database still exposes record count, random record IDs, schema, and some filesystem metadata.

SQLite is not currently SQLCipher-encrypted. Journal/WAL, temporary-file, backup, snapshot, and metadata leakage require further threat-model work. The current implementation uses DELETE journaling, FULL synchronous mode, secure_delete, in-memory SQLite temp storage, and restrictive Unix database-file permissions as defense-in-depth measures, not as a substitute for full-database encryption.

## Cryptography boundary

The current v1 implementation uses:
- Argon2id with a per-vault random salt and configured memory/time costs to derive a wrapping key.
- A random 256-bit vault key, wrapped with XChaCha20-Poly1305.
- XChaCha20-Poly1305 with a fresh random 192-bit nonce for each encrypted record.
- Authenticated associated data binding each ciphertext to its record identifier.
- Versioned encrypted record envelopes.

These choices are an initial implementation, not an independent cryptographic approval. Parameters require benchmarking across supported platforms and review. Do not implement cryptographic primitives in the frontend, Python, or Scala.

## Tauri boundary

- Keep IPC commands narrow and typed.
- Validate every command argument.
- Do not expose arbitrary filesystem or shell execution to the frontend.
- Do not expose secrets through debug logs.
- Keep capabilities and permissions minimal.
- Review browser-to-desktop communication as a separate trust boundary.

## Remaining security work

Threat-model review, independent crypto review, key rotation, encrypted backups/recovery, secure-note authorization, clipboard controls, browser integration, sharing, synchronization, and full-database/metadata protection remain future milestones.

## Browser extension trust boundary

The experimental Chrome extension uses a separate Rust Native Messaging host. The host opens the same local SQLite vault, unlocks it with the master password entered in the extension popup, and holds the derived key only for the lifetime of the native messaging connection. It exposes metadata for exact-origin Login matches and returns one selected credential only after an explicit user action. The extension uses activeTab and injects its content helper only after selection; it never submits a form. The host must independently verify the saved record's exact scheme, host, and port before returning a password. The bridge is experimental and requires independent review before real credentials are used.

## Item history retention and Trash operations

Item version history remains encrypted with the same per-record authenticated-encryption context as the current record. Device-local SQLite settings control age-based retention and the maximum number of versions per item. The Rust layer applies pruning in the same transaction as item updates/restores and when settings change. A zero-day retention setting means no age-based expiry; the per-item version cap still applies.

Trash restore-all removes deleted markers in one transaction. Empty Trash deletes encrypted history rows, encrypted records, and deleted markers in one transaction. These operations are irreversible when Empty Trash succeeds. SQLite secure-delete is enabled, but storage-level forensic erasure cannot be guaranteed on SSDs, snapshots, filesystem journals, or old backups.

## Developer secrets and migration

Developer Secret items use the existing encrypted record envelope and vault key. Project, environment, provider, secret name/value, rotation date, and notes are encrypted together in the record. The current implementation does not yet provide independent environment ACLs, secret versions, automatic rotation, or a separate backend workspace.

The import UI supports plaintext Bitwarden JSON exports and common CSV login exports. Imported records are individually encrypted by the Rust vault command as they are written. Import files are sensitive plaintext and should be handled accordingly. KDBX parsing, transactional batch import, and export formats remain future work.

## Optional components

Python and Scala are optional and must be invoked only when a real feature requires them. Avoid a permanently running Python service or JVM on resource-constrained devices.


## Expanded product areas

The planned product has three distinct user-facing areas:

- **Personal Vault:** individual credentials and private records.
- **Secrets Manager:** project- and environment-scoped developer and infrastructure secrets. Secret listings return metadata only; retrieving a value is an explicit operation.
- **Admin Console:** workspace, member, role, collection, policy, device/session, and activity administration for individuals and small organizations.

These are product boundaries, not claims of current implementation. The current Rust engine is a single-device local vault. Multi-user administration, shared collections, and collaboration require a separate identity and authorization model, synchronization service, and end-to-end encrypted key-distribution design. Never enforce permissions only in the TypeScript UI.

## Security settings boundary

PIN and biometric unlock are convenience mechanisms that authorize access to OS-protected local key material. They do not replace Argon2id-based master-password key wrapping. Full logout removes convenience-unlock authorization and requires the master password on the next unlock. See [SECURITY-SETTINGS.md](SECURITY-SETTINGS.md).
